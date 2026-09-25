/*
 * deploy.ts (T-M1-08, docs/03 section 9): deploy the three BlockOS contracts to the local node, write
 * deployments/localhost.json and export ABIs to packages/abi/.
 *
 *   npx hardhat run scripts/deploy.ts --network localhost
 *
 * Idempotent per chain: if deployments/localhost.json already points at live code on this chain, it
 * only re-exports ABIs. Deploying from deployer #0 at nonce 0 on a fresh node gives deterministic addresses.
 */
import * as fs from "fs";
import * as path from "path";
import { artifacts, ethers, network } from "hardhat";

const CHAIN_ID = 31337n;
const ABI_VERSION = "1.0.0";
const REPO_ROOT = path.resolve(__dirname, "../..");
const DEPLOYMENTS = path.join(REPO_ROOT, "deployments", "localhost.json");
const ABI_DIR = path.join(REPO_ROOT, "packages", "abi");
const CONTRACTS = ["PublisherRegistry", "SoftwareRegistry", "AuditAnchor"] as const;

function canonicalNow(): string {
  // RFC 3339 UTC with microseconds and Z (docs/07 section 2.1); JS has millisecond precision.
  return new Date().toISOString().replace(/\.(\d{3})Z$/, ".$1000Z");
}

async function exportAbis(): Promise<void> {
  fs.mkdirSync(ABI_DIR, { recursive: true });
  for (const name of CONTRACTS) {
    const artifact = await artifacts.readArtifact(name);
    const out = { contractName: name, abiVersion: ABI_VERSION, abi: artifact.abi };
    fs.writeFileSync(path.join(ABI_DIR, `${name}.json`), JSON.stringify(out, null, 2) + "\n");
  }
  console.log(`ABIs exported to ${ABI_DIR}`);
}

async function alreadyDeployed(): Promise<boolean> {
  if (!fs.existsSync(DEPLOYMENTS)) return false;
  const existing = JSON.parse(fs.readFileSync(DEPLOYMENTS, "utf8"));
  if (BigInt(existing.chainId) !== CHAIN_ID) return false;
  for (const name of CONTRACTS) {
    const address = existing.contracts?.[name]?.address;
    if (!address || (await ethers.provider.getCode(address)) === "0x") return false;
  }
  return true;
}

async function main(): Promise<void> {
  const { chainId } = await ethers.provider.getNetwork();
  if (chainId !== CHAIN_ID) {
    throw new Error(`BLK-CHAIN-003: expected chainId ${CHAIN_ID}, got ${chainId} (network ${network.name})`);
  }
  if (await alreadyDeployed()) {
    console.log(`already deployed on this chain (${DEPLOYMENTS})`);
    await exportAbis();
    return;
  }
  const [admin, relayer] = await ethers.getSigners();
  const nonce = await ethers.provider.getTransactionCount(admin.address);
  if (nonce !== 0) console.warn(`warning: deployer nonce is ${nonce}; addresses will not be the canonical ones`);

  const pr = await (await ethers.getContractFactory("PublisherRegistry")).deploy(admin.address, relayer.address);
  const prReceipt = await pr.deploymentTransaction()!.wait();
  const sr = await (
    await ethers.getContractFactory("SoftwareRegistry")
  ).deploy(admin.address, relayer.address, await pr.getAddress());
  const srReceipt = await sr.deploymentTransaction()!.wait();
  const aa = await (await ethers.getContractFactory("AuditAnchor")).deploy(admin.address, relayer.address);
  const aaReceipt = await aa.deploymentTransaction()!.wait();

  const doc = {
    chainId: Number(CHAIN_ID),
    abiVersion: ABI_VERSION,
    deployedAt: canonicalNow(),
    contracts: {
      PublisherRegistry: { address: await pr.getAddress(), deployBlock: prReceipt!.blockNumber },
      SoftwareRegistry: { address: await sr.getAddress(), deployBlock: srReceipt!.blockNumber },
      AuditAnchor: { address: await aa.getAddress(), deployBlock: aaReceipt!.blockNumber },
    },
    roles: { defaultAdmin: admin.address, securityAdmin: relayer.address },
  };
  fs.mkdirSync(path.dirname(DEPLOYMENTS), { recursive: true });
  fs.writeFileSync(DEPLOYMENTS, JSON.stringify(doc, null, 2) + "\n");
  console.log(JSON.stringify(doc.contracts));
  await exportAbis();
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
