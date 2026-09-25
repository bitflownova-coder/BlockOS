// The three trust dimensions, always shown separately (docs/05 section 2, NFR-014).
import type { Schemas } from "../api/client";
import { StatusBadge } from "./ui";

export function DimensionStrip({ dimensions }: { dimensions: Schemas["DimensionsOut"] | null | undefined }) {
  if (!dimensions) {
    return (
      <div className="flex flex-wrap gap-2 text-xs" data-testid="dimensions-unavailable">
        <StatusBadge value={null} label="⧗ dimensions unavailable (chain unreachable)" />
      </div>
    );
  }
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs" data-testid="dimension-strip">
      <span className="text-slate-500">Authenticity</span>
      <StatusBadge value={dimensions.authenticity} />
      <span className="text-slate-500">Publisher</span>
      <StatusBadge value={dimensions.currentTrust.publisherStatus} />
      <span className="text-slate-500">Key</span>
      <StatusBadge value={dimensions.currentTrust.keyStatus} />
      <span className="text-slate-500">Release</span>
      <StatusBadge value={dimensions.approval.releaseStatus} />
    </div>
  );
}
