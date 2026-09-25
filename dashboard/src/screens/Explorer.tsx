// SCR-18 Block Explorer (docs/09 section 5): a BlockOS-oriented explorer — linked block strip, block and tx detail
// decoded with the frozen ABIs (function, args, events, and for reverts the custom error with its BLK code).
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { useBlock, useBlocks, useTx, type TxDetail } from "../api/forensics";
import { useChainOffline } from "../components/Layout";
import { Card, ErrorCard, HashText, Skeleton, StatusBadge } from "../components/ui";

type Labels = Record<string, string>;

function Addr({ value, labels }: { value: string | null | undefined; labels?: Labels }) {
  if (!value) return <span>—</span>;
  const label = labels?.[value.toLowerCase()];
  return (
    <span>
      {label ? <strong>{label} </strong> : null}
      <HashText value={value} />
    </span>
  );
}

export function Explorer() {
  const { n, hash } = useParams();
  const navigate = useNavigate();
  const offline = useChainOffline();
  const blocks = useBlocks();
  const [query, setQuery] = useState("");
  const go = () => {
    const q = query.trim();
    if (/^0x[0-9a-fA-F]{64}$/.test(q)) navigate(`/explorer/tx/${q}`);
    else if (/^\d+$/.test(q)) navigate(`/explorer/block/${q}`);
  };
  return (
    <div className="space-y-4" data-testid="explorer">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="text-xl font-semibold">Explorer</h1>
        <input
          aria-label="Block number or tx hash"
          className="min-w-[16rem] flex-1 rounded border px-2 py-1 font-mono text-sm"
          placeholder="block # / tx hash"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && go()}
        />
        <button type="button" className="rounded bg-blue-700 px-3 py-1 text-sm text-white" onClick={go}>
          Go
        </button>
      </div>
      {offline && (
        <p className="rounded border border-red-300 bg-red-50 p-2 text-sm">
          Explorer unavailable — blockchain unreachable.
        </p>
      )}
      {blocks.isPending && <Skeleton rows={2} />}
      {blocks.isError && <ErrorCard error={blocks.error} onRetry={() => void blocks.refetch()} />}
      {blocks.data && (
        <div className="flex flex-wrap items-center gap-1 text-xs" data-testid="block-strip">
          {blocks.data.items.slice(0, 10).map((b, i) => (
            <span key={b.number} className="flex items-center gap-1">
              {i > 0 && <span aria-hidden>←</span>}
              <Link
                to={`/explorer/block/${b.number}`}
                className={`rounded border px-2 py-1 font-mono ${String(b.number) === n ? "border-blue-600 bg-blue-50" : "bg-white"}`}
                title={`hash ${b.hash} parent ${b.parentHash}`}
                data-block={b.number}
              >
                #{b.number}
                {b.blockosTxCount > 0 ? ` · ${b.blockosTxCount} BlockOS` : ""}
              </Link>
            </span>
          ))}
        </div>
      )}
      {n && <BlockDetail n={n} />}
      {hash && <TxView hash={hash} />}
    </div>
  );
}

function BlockDetail({ n }: { n: string }) {
  const block = useBlock(n);
  if (block.isPending) return <Skeleton rows={3} />;
  if (block.isError) return <ErrorCard error={block.error} onRetry={() => void block.refetch()} />;
  const { block: b, transactions } = block.data;
  const labels = (block.data as unknown as { labels?: Labels }).labels;
  return (
    <Card title={`Block #${b.number}`}>
      <div className="space-y-1 text-xs" data-testid="block-detail">
        <div>
          hash <HashText value={b.hash} /> · parent <HashText value={b.parentHash} /> · time{" "}
          {new Date(b.timestamp * 1000).toLocaleTimeString()} · txs {b.txCount} ({b.blockosTxCount} BlockOS)
        </div>
        {transactions.map((t) => (
          <div key={t.hash} className="rounded border p-2" data-tx={t.hash}>
            <Link className="text-blue-700 underline" to={`/explorer/tx/${t.hash}`}>
              tx <HashText value={t.hash} />
            </Link>{" "}
            from <Addr value={t.from} labels={labels} /> →{" "}
            {t.contract ? `${t.contract}.${t.function ?? "?"}` : <Addr value={t.to} labels={labels} />}{" "}
            <StatusBadge
              value={t.status === 1 ? "VALID" : "INVALID"}
              label={t.status === 1 ? "success" : "reverted"}
            />
            {t.decodedArgs && (
              <div className="mt-1 break-all font-mono text-slate-600">{argsText(t.decodedArgs)}</div>
            )}
          </div>
        ))}
      </div>
    </Card>
  );
}

function argsText(args: Record<string, unknown>): string {
  return Object.entries(args)
    .map(([k, v]) => `${k} ${typeof v === "string" && v.length > 20 ? `${v.slice(0, 10)}…` : String(v)}`)
    .join(" · ");
}

function TxView({ hash }: { hash: string }) {
  const tx = useTx(hash);
  if (tx.isPending) return <Skeleton rows={3} />;
  if (tx.isError) return <ErrorCard error={tx.error} onRetry={() => void tx.refetch()} />;
  const d: TxDetail & { labels?: Labels } = tx.data;
  return (
    <Card title="Transaction">
      <div className="space-y-1 text-xs" data-testid="tx-detail">
        <div>
          <HashText value={d.tx.hash} /> · block{" "}
          <Link className="text-blue-700 underline" to={`/explorer/block/${d.tx.blockNumber}`}>
            #{d.tx.blockNumber}
          </Link>{" "}
          · from <Addr value={d.tx.from} labels={d.labels} /> → <Addr value={d.tx.to} labels={d.labels} />
        </div>
        {d.decodedCall && (
          <div data-testid="decoded-call">
            <strong>
              {d.decodedCall.contract}.{d.decodedCall.function ?? "?"}
            </strong>{" "}
            <span className="break-all font-mono">
              {d.decodedCall.args ? argsText(d.decodedCall.args) : ""}
            </span>
          </div>
        )}
        {d.decodedEvents.map((e) => (
          <div key={e.logIndex}>
            event <strong>{e.event}</strong> ✓{" "}
            <span className="break-all font-mono text-slate-600">{argsText(e.args)}</span>
          </div>
        ))}
        <div>
          status {d.receipt.status === 1 ? "✓ success" : "✕ reverted"} · gas{" "}
          {d.receipt.gasUsed.toLocaleString()}
        </div>
        {d.decodedError && (
          <div className="font-semibold text-red-700" data-testid="decoded-error">
            {d.decodedError.error ?? "revert"} ({d.decodedError.code})
          </div>
        )}
      </div>
    </Card>
  );
}
