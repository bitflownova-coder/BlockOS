// Shared test helpers. The digest/key functions here are an independent TypeScript implementation of
// docs/03 section 5, used to check the contracts (never the other way round).
import { ethers } from "hardhat";
import type { Signer } from "ethers";

export const abi = ethers.AbiCoder.defaultAbiCoder();
export const ZERO32 = ethers.ZeroHash;
export const id32 = (s: string): string => ethers.encodeBytes32String(s);
export const sha = (s: string): string => ethers.sha256(ethers.toUtf8Bytes(s));

export const PublisherStatus = { ACTIVE: 0n, SUSPENDED: 1n, REVOKED: 2n } as const;
export const KeyStatus = { ACTIVE: 0n, REVOKED: 1n } as const;
export const ReleaseStatus = { PENDING: 0n, APPROVED: 1n, REVOKED: 2n } as const;
export const Reason = {
  NONE: 0,
  COMPROMISED: 1,
  LOST: 2,
  ROTATED: 3,
  PUBLISHER_REVOKED: 4,
  VULNERABLE: 5,
  OTHER: 6,
} as const;
export const DeviceStatus = { ACTIVE: 0n, UNENROLLED: 1n } as const;
export const Code = {
  TRUSTED: 0n,
  UNKNOWN_RELEASE: 1n,
  HASH_MISMATCH: 2n,
  BAD_SIGNATURE: 3n,
  KEY_REVOKED: 4n,
  PUBLISHER_SUSPENDED: 5n,
  PUBLISHER_REVOKED: 6n,
  NOT_APPROVED: 7n,
  RELEASE_REVOKED: 8n,
  DOWNGRADE: 9n,
} as const;

export const roleId = (name: string): string => ethers.keccak256(ethers.toUtf8Bytes(name));
export const SECURITY_ADMIN_ROLE = roleId("SECURITY_ADMIN_ROLE");
export const PUBLISHER_ROLE = roleId("PUBLISHER_ROLE");
export const AGENT_ROLE = roleId("AGENT_ROLE");
export const LOCKED_ROLE = roleId("LOCKED_ROLE");
export const RELEASE_TYPEHASH = roleId("BlockOS.Release.v1");

export function releaseKeyOf(softwareId: string, seq: number | bigint): string {
  return ethers.keccak256(abi.encode(["bytes32", "uint32"], [softwareId, seq]));
}

export function batchIdOf(deviceId: string, epoch: number | bigint, firstSeq: number | bigint): string {
  return ethers.keccak256(abi.encode(["bytes32", "uint32", "uint64"], [deviceId, epoch, firstSeq]));
}

export function installationIdOf(deviceId: string, releaseKey: string, nonce: string): string {
  return ethers.keccak256(abi.encode(["bytes32", "bytes32", "bytes32"], [deviceId, releaseKey, nonce]));
}

export function releaseDigestTs(
  chainId: bigint,
  registry: string,
  softwareId: string,
  seq: number | bigint,
  version: string,
  fileHash: string,
  previousReleaseKey: string,
): string {
  return ethers.keccak256(
    abi.encode(
      ["bytes32", "uint256", "address", "bytes32", "uint32", "bytes32", "bytes32", "bytes32"],
      [
        RELEASE_TYPEHASH,
        chainId,
        registry,
        softwareId,
        seq,
        ethers.keccak256(ethers.toUtf8Bytes(version)),
        fileHash,
        previousReleaseKey,
      ],
    ),
  );
}

export async function chainId(): Promise<bigint> {
  return (await ethers.provider.getNetwork()).chainId;
}

/** EIP-191 personal_sign over the 32-byte digest (docs/03 section 5). */
export async function signRelease(
  signer: Signer,
  registry: string,
  softwareId: string,
  seq: number | bigint,
  version: string,
  fileHash: string,
  previousReleaseKey: string,
): Promise<string> {
  const digest = releaseDigestTs(await chainId(), registry, softwareId, seq, version, fileHash, previousReleaseKey);
  return signer.signMessage(ethers.getBytes(digest));
}

export async function deployAll() {
  const signers = await ethers.getSigners();
  const [admin, sec, keyA, keyB, keyC, shadow, agent1, agent2, other] = signers;
  const pr = await (await ethers.getContractFactory("PublisherRegistry")).deploy(admin.address, sec.address);
  const sr = await (
    await ethers.getContractFactory("SoftwareRegistry")
  ).deploy(admin.address, sec.address, await pr.getAddress());
  const aa = await (await ethers.getContractFactory("AuditAnchor")).deploy(admin.address, sec.address);
  return { pr, sr, aa, admin, sec, keyA, keyB, keyC, shadow, agent1, agent2, other, signers };
}

export const PUB1 = id32("PUB-001");
export const PUB2 = id32("PUB-002");
export const SW1 = id32("SW-001");
export const SW2 = id32("SW-002");
export const DEV1 = id32("LAB-PC-01");
export const DEV2 = id32("LAB-PC-02");
export const FP = sha("novasoft-identity");
