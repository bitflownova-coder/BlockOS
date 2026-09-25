/*
 * merkle_ref.ts (T-M1-09, docs/07 section 4 and docs/19 section 4.3): independent reference Merkle
 * implementation using only Node's crypto module. Writes merkle.v1.json, which blockos_core.merkle
 * (Python, M5) must reproduce.
 *
 * Rules: leaves ordered as given; node = SHA-256(0x01 || left || right); odd count at any level ->
 * duplicate the last node; a single leaf is the root.
 * Run from contracts/:  npx ts-node --transpile-only ../scripts/vectors/merkle_ref.ts [--check]
 */
import { createHash } from "crypto";
import * as fs from "fs";
import * as path from "path";

const OUT = path.resolve(__dirname, "../../packages/blockos_core/tests/vectors/merkle.v1.json");
const sha256 = (...parts: Buffer[]): Buffer => createHash("sha256").update(Buffer.concat(parts)).digest();
const hex = (b: Buffer): string => "0x" + b.toString("hex");
const leaf = (i: number): Buffer => sha256(Buffer.from(`leaf-${i}`, "utf8"));

function levels(leaves: Buffer[]): Buffer[][] {
  if (leaves.length === 0) throw new Error("empty tree not allowed");
  const out: Buffer[][] = [leaves];
  let level = leaves;
  while (level.length > 1) {
    const next: Buffer[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : level[i];
      next.push(sha256(Buffer.from([0x01]), left, right));
    }
    out.push(next);
    level = next;
  }
  return out;
}

function proof(tree: Buffer[][], index: number): { hash: string; position: "L" | "R" }[] {
  const steps: { hash: string; position: "L" | "R" }[] = [];
  let idx = index;
  for (let depth = 0; depth < tree.length - 1; depth++) {
    const level = tree[depth];
    if (idx % 2 === 0) {
      const sibling = idx + 1 < level.length ? level[idx + 1] : level[idx];
      steps.push({ hash: hex(sibling), position: "R" });
    } else {
      steps.push({ hash: hex(level[idx - 1]), position: "L" });
    }
    idx = Math.floor(idx / 2);
  }
  return steps;
}

const sizes = [1, 2, 3, 4, 5, 100];
const proofTargets: Record<number, number[]> = { 1: [0], 3: [2], 5: [0, 4], 100: [0, 37, 99] };
const trees = sizes.map((n) => {
  const leaves = Array.from({ length: n }, (_, i) => leaf(i));
  const tree = levels(leaves);
  return {
    leafCount: n,
    root: hex(tree[tree.length - 1][0]),
    proofs: (proofTargets[n] ?? []).map((i) => ({ index: i, leaf: hex(leaves[i]), proof: proof(tree, i) })),
  };
});

const doc = {
  schema: "blockos.vectors.merkle.v1",
  generatedBy: "scripts/vectors/merkle_ref.ts (Node crypto reference implementation)",
  leafDefinition: "leaf_i = SHA-256(UTF-8('leaf-' + i)), i = 0..n-1",
  nodeRule: "SHA-256(0x01 || left || right); odd level duplicates its last node",
  proofFormat: "position = side of the sibling relative to the running hash",
  trees,
};
const text = JSON.stringify(doc, null, 2) + "\n";
if (process.argv.includes("--check")) {
  if (fs.readFileSync(OUT, "utf8") !== text) {
    console.error("merkle.v1.json differs from the reference output");
    process.exit(1);
  }
  console.log("merkle.v1.json matches the reference implementation");
} else {
  fs.writeFileSync(OUT, text);
  console.log(`wrote ${OUT}`);
}
