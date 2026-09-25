// Shared presentational components (docs/09 sections 1-2).
import { useState, type ReactNode } from "react";
import { ApiError } from "../api/client";
import { badgeFor, toneClass } from "../domain/badges";
import { displayAddress, shortHash } from "../domain/format";

export function StatusBadge({ value, label }: { value: string | null | undefined; label?: string }) {
  const b = badgeFor(value);
  return (
    <span
      className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs font-semibold ${toneClass[b.tone]}`}
      data-status={value ?? "UNAVAILABLE"}
    >
      <span aria-hidden>{b.icon}</span>
      {label ?? b.label}
    </span>
  );
}

export function HashText({
  value,
  address = false,
}: {
  value: string | null | undefined;
  address?: boolean;
}) {
  const [copied, setCopied] = useState(false);
  if (!value) return <span className="text-slate-400">—</span>;
  const full = address ? displayAddress(value) : value;
  return (
    <span className="inline-flex items-center gap-1 font-mono text-xs" title={full}>
      {shortHash(full)}
      <button
        type="button"
        className="text-slate-400 hover:text-slate-700"
        aria-label="Copy to clipboard"
        onClick={() => {
          void navigator.clipboard?.writeText(full).then(() => {
            setCopied(true);
            setTimeout(() => setCopied(false), 1200);
          });
        }}
      >
        {copied ? "✓" : "⧉"}
      </button>
    </span>
  );
}

export function ErrorCard({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const e = error instanceof ApiError ? error : null;
  return (
    <div role="alert" className="rounded border border-red-300 bg-red-50 p-4 text-sm text-red-900">
      <div className="font-semibold">
        {e?.code ?? "Error"}: {e?.message ?? String(error)}
      </div>
      {e?.correlationId && (
        <div className="mt-1 text-xs">
          correlationId <HashText value={e.correlationId} />
        </div>
      )}
      {onRetry && (
        <button
          type="button"
          className="mt-2 rounded border border-red-400 px-2 py-1 text-xs"
          onClick={onRetry}
        >
          Retry
        </button>
      )}
    </div>
  );
}

export function Skeleton({ rows = 3 }: { rows?: number }) {
  return (
    <div className="animate-pulse space-y-2" aria-busy="true">
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="h-4 rounded bg-slate-200" />
      ))}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="rounded border border-dashed border-slate-300 p-6 text-center text-sm text-slate-500">
      {children}
    </div>
  );
}

export function Card({
  title,
  children,
  actions,
}: {
  title: string;
  children: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <section className="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-600">{title}</h2>
        {actions}
      </div>
      {children}
    </section>
  );
}

export function Modal({
  title,
  onClose,
  children,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
}) {
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
      role="dialog"
      aria-modal
      aria-label={title}
    >
      <div className="w-full max-w-lg rounded-lg bg-white p-5 shadow-xl">
        <div className="mb-4 flex items-center justify-between">
          <h2 className="text-lg font-semibold">{title}</h2>
          <button
            type="button"
            aria-label="Close"
            onClick={onClose}
            className="text-slate-500 hover:text-slate-800"
          >
            ✕
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}
