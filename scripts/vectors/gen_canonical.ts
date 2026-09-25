/*
 * gen_canonical.ts (T-M2-01, docs/19 section 4.2): independent TypeScript implementation of the canonical
 * serialisation rules (docs/07 section 2). blockos_core.canonical (Python) must reproduce every vector.
 *
 * Run from contracts/:  npx ts-node --transpile-only -P tsconfig.json ../scripts/vectors/gen_canonical.ts [--check]
 */
import { createHash } from "crypto";
import * as fs from "fs";
import * as path from "path";

const OUT = path.resolve(__dirname, "../../packages/blockos_core/tests/vectors/canonical.v1.json");

// Code-point comparison (NOT JavaScript's default UTF-16 code-unit order).
function compareCodePoints(a: string, b: string): number {
  const x = Array.from(a).map((c) => c.codePointAt(0)!);
  const y = Array.from(b).map((c) => c.codePointAt(0)!);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    if (x[i] !== y[i]) return x[i] - y[i];
  }
  return x.length - y.length;
}

function canonical(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isInteger(value)) throw new Error("float");
    return String(value);
  }
  if (typeof value === "string") return JSON.stringify(value.normalize("NFC"));
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (typeof value === "object") {
    const entries = new Map<string, unknown>();
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const nk = k.normalize("NFC");
      if (entries.has(nk)) throw new Error("duplicate key after NFC");
      entries.set(nk, v);
    }
    const keys = [...entries.keys()].sort(compareCodePoints);
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonical(entries.get(k))).join(",") + "}";
  }
  throw new Error("unsupported");
}

const pad = (n: number, w = 2) => String(n).padStart(w, "0");

// Independent timestamp normaliser: ISO 8601 with offset -> UTC, fractions truncated to 6 digits.
function normalizeTimestamp(text: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$/.exec(text);
  if (!m) throw new Error(`bad timestamp ${text}`);
  const [, y, mo, d, h, mi, s, frac = "", tz] = m;
  const offsetMin = tz === "Z" ? 0 : (tz[0] === "-" ? -1 : 1) * (Number(tz.slice(1, 3)) * 60 + Number(tz.slice(4, 6)));
  const ms = Date.UTC(Number(y), Number(mo) - 1, Number(d), Number(h), Number(mi) - offsetMin, Number(s));
  const t = new Date(ms);
  const micro = (frac + "000000").slice(0, 6);
  return (
    `${t.getUTCFullYear()}-${pad(t.getUTCMonth() + 1)}-${pad(t.getUTCDate())}T` +
    `${pad(t.getUTCHours())}:${pad(t.getUTCMinutes())}:${pad(t.getUTCSeconds())}.${micro}Z`
  );
}

const positive: Record<string, unknown> = {
  key_order_nested: { b: 1, a: { d: [3, { z: null, y: true }], c: "x" } },
  nfc_keys_and_values: { name: "e\u0301cole", "e\u0301t\u00e9": "caf\u0065\u0301" },
  non_ascii: { city: "Zürich", zh: "中文", emoji: "🔒" },
  nulls_bools_empty: { a: null, b: false, c: true, d: [], e: {} },
  integers: { max: 9007199254740991, min: -9007199254740991, zero: 0 },
  escapes: { s: 'line\nbreak "q" \\ tab\t ctrl\u0001 del\u007f' },
  astral_key_order: { "😀": 1, "\uFFFD": 2, a: 0, "\u00e9": 3 },
  timestamp_string: { occurredAt: "2026-10-05T10:15:02.123456Z" },
  envelope_like: {
    schemaVersion: 1,
    deviceId: "LAB-PC-01",
    epoch: 1,
    seq: 42,
    eventType: "FILE_CREATED",
    occurredAt: "2026-10-05T10:15:02.123456Z",
    source: "watchdog",
    severity: "INFO",
    payload: { path: "C:\\Users\\alice\\Downloads\\demo-042.txt", isDirectory: false, sizeBytes: 12, sha256: null },
    prevHash: "0x" + "ab".repeat(32),
  },
};

const negative = [
  { name: "float", inputJson: '{"x":1.5}' },
  { name: "exponent_float", inputJson: '{"x":1e3}' },
  { name: "nan", inputJson: '{"x":NaN}' },
  { name: "infinity", inputJson: '{"x":Infinity}' },
  { name: "duplicate_after_nfc", inputJson: '{"\\u00e9":1,"e\\u0301":2}' },
];

const tsInputs = [
  "2026-10-05T12:15:02.123456+02:00",
  "2026-10-05T10:15:02Z",
  "2026-10-05T10:15:02.9999999+00:00",
  "2026-12-31T23:30:00.5-01:00",
  "2026-03-01T00:00:00.000001+05:30",
];

const doc = {
  schema: "blockos.vectors.canonical.v1",
  generatedBy: "scripts/vectors/gen_canonical.ts (independent of blockos_core.canonical)",
  positive: Object.entries(positive).map(([name, input]) => {
    const bytes = Buffer.from(canonical(input), "utf8");
    return { name, input, canonicalHex: "0x" + bytes.toString("hex"), sha256: "0x" + createHash("sha256").update(bytes).digest("hex") };
  }),
  negative,
  timestamps: {
    normalize: tsInputs.map((input) => ({ input, expected: normalizeTimestamp(input) })),
    parseAccepts: ["2026-10-05T10:15:02.123456Z", "1970-01-01T00:00:00.000000Z"],
    parseRejects: [
      "2026-10-05T10:15:02Z",
      "2026-10-05T10:15:02.123456+00:00",
      "2026-10-05 10:15:02.123456Z",
      "2026-10-05T10:15:02.1234567Z",
      "2026-10-05T10:15:02.12345Z",
    ],
  },
};

const text = JSON.stringify(doc, null, 2) + "\n";
if (process.argv.includes("--check")) {
  if (fs.readFileSync(OUT, "utf8") !== text) {
    console.error("canonical.v1.json differs from the generator output");
    process.exit(1);
  }
  console.log("canonical.v1.json matches the TypeScript generator");
} else {
  fs.writeFileSync(OUT, text);
  console.log(`wrote ${OUT}`);
}
