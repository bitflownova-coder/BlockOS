// Status badge vocabulary (docs/09 section 2). Status is never conveyed by colour alone: every badge has an icon.
export type Tone = "green" | "amber" | "red" | "slate" | "blue";

export interface Badge {
  tone: Tone;
  icon: string;
  label: string;
}

const verdicts: Record<string, Badge> = {
  TRUSTED: { tone: "green", icon: "✓", label: "TRUSTED" },
  NOT_APPROVED: { tone: "amber", icon: "⏸", label: "PENDING APPROVAL" },
  PUBLISHER_SUSPENDED: { tone: "amber", icon: "⏸", label: "PUBLISHER SUSPENDED" },
  UNKNOWN_RELEASE: { tone: "red", icon: "✕", label: "UNKNOWN" },
  HASH_MISMATCH: { tone: "red", icon: "✕", label: "TAMPERED" },
  BAD_SIGNATURE: { tone: "red", icon: "✕", label: "BAD SIGNATURE" },
  KEY_REVOKED: { tone: "red", icon: "✕", label: "KEY REVOKED" },
  PUBLISHER_REVOKED: { tone: "red", icon: "✕", label: "PUBLISHER REVOKED" },
  RELEASE_REVOKED: { tone: "red", icon: "✕", label: "REVOKED" },
  DOWNGRADE: { tone: "red", icon: "✕", label: "DOWNGRADE" },
  VERIFICATION_UNAVAILABLE: { tone: "slate", icon: "⧗", label: "UNAVAILABLE" },
};

const states: Record<string, Badge> = {
  ACTIVE: { tone: "green", icon: "●", label: "ACTIVE" },
  APPROVED: { tone: "green", icon: "●", label: "APPROVED" },
  SUSPENDED: { tone: "amber", icon: "◐", label: "SUSPENDED" },
  PENDING: { tone: "amber", icon: "◐", label: "PENDING" },
  REVOKED: { tone: "red", icon: "⊘", label: "REVOKED" },
  ONLINE: { tone: "green", icon: "●", label: "ONLINE" },
  LAGGING: { tone: "amber", icon: "●", label: "LAGGING" },
  OFFLINE: { tone: "red", icon: "●", label: "OFFLINE" },
  VALID: { tone: "green", icon: "✓", label: "VALID" },
  INVALID: { tone: "red", icon: "✕", label: "INVALID" },
  NOT_CHECKED: { tone: "slate", icon: "–", label: "NOT CHECKED" },
  MATCH: { tone: "green", icon: "✓", label: "MATCH" },
  MISMATCH: { tone: "red", icon: "✕", label: "MISMATCH" },
  QUEUED: { tone: "slate", icon: "○", label: "QUEUED" },
  SUBMITTED: { tone: "blue", icon: "◔", label: "SUBMITTED" },
  CONFIRMED: { tone: "green", icon: "✓", label: "CONFIRMED" },
  FAILED: { tone: "red", icon: "✕", label: "FAILED" },
};

export function badgeFor(value: string | null | undefined): Badge {
  if (!value) return { tone: "slate", icon: "⧗", label: "UNAVAILABLE" };
  return verdicts[value] ?? states[value] ?? { tone: "slate", icon: "•", label: value };
}

export const toneClass: Record<Tone, string> = {
  green: "bg-green-100 text-green-800 border-green-600",
  amber: "bg-amber-100 text-amber-900 border-amber-500",
  red: "bg-red-100 text-red-800 border-red-600",
  slate: "bg-slate-100 text-slate-700 border-slate-400",
  blue: "bg-blue-100 text-blue-800 border-blue-600",
};
