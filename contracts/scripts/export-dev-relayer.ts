/*
 * export-dev-relayer.ts (T-M2-11, docs/10 section 4): write the development relayer keystore.
 *
 * The relayer holds SECURITY_ADMIN_ROLE; in development that is Hardhat account #1 (docs/03 section 9.1).
 * Its key is derived from Hardhat's public test configuration at run time (never copied into the repo) and
 * written encrypted (scrypt) to <BLOCKOS_DATA_DIR>/keys/backend/relayer.json with BLOCKOS_KEYSTORE_PASS.
 * Refuses to run on any chain other than 31337 and never overwrites an existing keystore.
 *
 *   npx hardhat run scripts/export-dev-relayer.ts --network localhost
 */
import * as fs from "fs";
import * as path from "path";
import { config, ethers } from "hardhat";

async function main(): Promise<void> {
  const { chainId } = await ethers.provider.getNetwork();
  if (chainId !== 31337n) throw new Error(`refusing: chainId ${chainId} is not the local development chain 31337`);
  const dataDir = process.env.BLOCKOS_DATA_DIR;
  const passphrase = process.env.BLOCKOS_KEYSTORE_PASS;
  if (!dataDir || !passphrase) throw new Error("BLOCKOS_DATA_DIR and BLOCKOS_KEYSTORE_PASS must be set");
  const out = path.join(dataDir, "keys", "backend", "relayer.json");
  const [, relayer] = await ethers.getSigners();
  if (fs.existsSync(out)) {
    const existing = JSON.parse(fs.readFileSync(out, "utf8"));
    console.log(`relayer keystore exists (${out}) address 0x${existing.address}`);
    return;
  }
  const accounts = config.networks.hardhat.accounts as { mnemonic: string; path: string };
  const wallet = ethers.HDNodeWallet.fromPhrase(accounts.mnemonic, undefined, `${accounts.path}/1`);
  if (wallet.address !== relayer.address) throw new Error("derived relayer does not match Hardhat account #1");
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, await wallet.encrypt(passphrase));
  console.log(`relayer keystore written (${out}) address ${wallet.address}`);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
