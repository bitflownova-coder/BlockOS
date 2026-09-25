/*
 * gen_crypto.ts (T-M1-09, docs/19 section 4.1): TypeScript side of the cross-language crypto vectors.
 * An independent Python generator (scripts/vectors/gen_crypto.py, T-M2-02) must produce identical output.
 *
 * Run from contracts/:  npx ts-node --transpile-only ../scripts/vectors/gen_crypto.ts [--check]
 * Keys are derived from public seed strings: LOCAL-TEST-ONLY, never valid anywhere but chain 31337 tests.
 */
import * as fs from "fs";
import * as path from "path";
import { createRequire } from "module";

const contractsRequire = createRequire(path.resolve(__dirname, "../../contracts/package.json"));
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const { ethers } = contractsRequire("ethers") as any;

const OUT = path.resolve(__dirname, "../../packages/blockos_core/tests/vectors/crypto.v1.json");
const CHAIN_ID = 31337;
// SoftwareRegistry address on a fresh node: deployer #0 nonce 1 (deploy order in contracts/scripts/deploy.ts)
const SOFTWARE_REGISTRY = "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512";
const KEY_SEEDS = ["BlockOS LOCAL-TEST-ONLY vector key A", "BlockOS LOCAL-TEST-ONLY vector key B"];
const abi = ethers.AbiCoder.defaultAbiCoder();

const b32 = (s: string): string => ethers.encodeBytes32String(s);
const wallet = (seed: string) => new ethers.Wallet(ethers.keccak256(ethers.toUtf8Bytes(seed)));
const sha256Text = (s: string): string => ethers.sha256(ethers.toUtf8Bytes(s));

function releaseDigest(i: {
  chainId: number;
  softwareRegistry: string;
  softwareId: string;
  releaseSequence: number;
  version: string;
  fileHash: string;
  previousReleaseKey: string;
}): string {
  return ethers.keccak256(
    abi.encode(
      ["bytes32", "uint256", "address", "bytes32", "uint32", "bytes32", "bytes32", "bytes32"],
      [
        ethers.keccak256(ethers.toUtf8Bytes("BlockOS.Release.v1")),
        i.chainId,
        i.softwareRegistry,
        i.softwareId,
        i.releaseSequence,
        ethers.keccak256(ethers.toUtf8Bytes(i.version)),
        i.fileHash,
        i.previousReleaseKey,
      ],
    ),
  );
}

async function main(): Promise<void> {
  const ids = ["PUB-001", "SW-001", "LAB-PC-01", "LAB-PC-02", "CUSTODY-LOG"].map((text) => ({ text, bytes32: b32(text) }));
  const sw = b32("SW-001");
  const releaseKey = [1, 2, 3].map((seq) => ({
    softwareIdText: "SW-001",
    softwareId: sw,
    releaseSequence: seq,
    releaseKey: ethers.keccak256(abi.encode(["bytes32", "uint32"], [sw, seq])),
  }));
  const dev = b32("LAB-PC-01");
  const batchId = [
    [1, 1],
    [1, 101],
    [2, 1],
  ].map(([epoch, firstSeq]) => ({
    deviceIdText: "LAB-PC-01",
    deviceId: dev,
    epoch,
    firstSeq,
    batchId: ethers.keccak256(abi.encode(["bytes32", "uint32", "uint64"], [dev, epoch, firstSeq])),
  }));
  const nonce = ethers.keccak256(ethers.toUtf8Bytes("install-nonce-1"));
  const installationId = [
    {
      deviceId: dev,
      releaseKey: releaseKey[0].releaseKey,
      installNonce: nonce,
      installationId: ethers.keccak256(
        abi.encode(["bytes32", "bytes32", "bytes32"], [dev, releaseKey[0].releaseKey, nonce]),
      ),
    },
  ];

  const wallets = KEY_SEEDS.map(wallet);
  const releaseCases = [
    { seq: 1, version: "1.0.0", prev: ethers.ZeroHash },
    { seq: 2, version: "1.1.0", prev: releaseKey[0].releaseKey },
    { seq: 3, version: "1.2.0-β", prev: releaseKey[1].releaseKey }, // non-ASCII version: keccak over UTF-8
  ];
  const releaseDigestVectors = [];
  for (const c of releaseCases) {
    const inputs = {
      chainId: CHAIN_ID,
      softwareRegistry: SOFTWARE_REGISTRY,
      softwareId: sw,
      releaseSequence: c.seq,
      version: c.version,
      fileHash: sha256Text(`NovaEditor-${c.version}`),
      previousReleaseKey: c.prev,
    };
    const digest = releaseDigest(inputs);
    const signatures = [];
    for (let i = 0; i < wallets.length; i++) {
      signatures.push({
        keySeed: KEY_SEEDS[i],
        address: wallets[i].address,
        signature: await wallets[i].signMessage(ethers.getBytes(digest)),
      });
    }
    releaseDigestVectors.push({ inputs, digest, ethSignedMessageHash: ethers.hashMessage(ethers.getBytes(digest)), signatures });
  }

  // Agent request authentication (docs/08 section 3). Body hash is 0x-prefixed lowercase hex.
  const body = '{"deviceId":"LAB-PC-01","status":"RUNNING"}';
  const bodySha256 = sha256Text(body);
  const method = "POST";
  const reqPath = "/api/v1/agent/heartbeat";
  const timestamp = "2026-10-05T10:15:00.000000Z";
  const message = ethers.keccak256(ethers.toUtf8Bytes(`${method}\n${reqPath}\n${timestamp}\n${bodySha256}`));
  const agentAuth = [
    {
      method,
      path: reqPath,
      timestamp,
      body,
      bodySha256,
      message,
      keySeed: KEY_SEEDS[0],
      address: wallets[0].address,
      signature: await wallets[0].signMessage(ethers.getBytes(message)),
    },
  ];

  const doc = {
    schema: "blockos.vectors.crypto.v1",
    generatedBy: "scripts/vectors/gen_crypto.ts (independent Python generator: scripts/vectors/gen_crypto.py)",
    keyDerivation: "privateKey = keccak256(utf8(keySeed)); LOCAL-TEST-ONLY",
    ids,
    releaseKey,
    batchId,
    installationId,
    releaseDigest: releaseDigestVectors,
    agentAuth,
  };
  const text = JSON.stringify(doc, null, 2) + "\n";
  if (process.argv.includes("--check")) {
    const existing = fs.readFileSync(OUT, "utf8");
    if (existing !== text) {
      console.error("crypto.v1.json differs from the generator output");
      process.exit(1);
    }
    console.log("crypto.v1.json matches the TypeScript generator");
    return;
  }
  fs.writeFileSync(OUT, text);
  console.log(`wrote ${OUT}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
