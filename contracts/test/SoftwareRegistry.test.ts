import { expect } from "chai";
import { ethers, network } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-toolbox/network-helpers";
import * as fs from "fs";
import * as path from "path";
import type { Signer } from "ethers";
import {
  Code,
  FP,
  PUB1,
  PUB2,
  Reason,
  ReleaseStatus,
  SW1,
  SW2,
  ZERO32,
  chainId,
  deployAll,
  releaseDigestTs,
  releaseKeyOf,
  sha,
  signRelease,
} from "./helpers";

async function withSoftware() {
  const f = await deployAll();
  await f.pr.connect(f.sec).registerPublisher(PUB1, "NovaSoft Demo Ltd", FP, f.keyA.address);
  await f.pr.connect(f.sec).addKey(PUB1, f.keyB.address);
  await f.sr.connect(f.keyA).registerSoftware(SW1, PUB1, "NovaEditor");
  return f;
}

type F = Awaited<ReturnType<typeof withSoftware>>;

interface Rel {
  seq: number;
  version?: string;
  fileHash?: string;
  prev?: string;
  signer?: Signer;
  sender?: Signer;
  softwareId?: string;
}

async function register(f: F, r: Rel) {
  const version = r.version ?? `1.${r.seq - 1}.0`;
  const fileHash = r.fileHash ?? sha(`NovaEditor-${version}`);
  const prev = r.prev ?? (r.seq === 1 ? ZERO32 : releaseKeyOf(SW1, r.seq - 1));
  const softwareId = r.softwareId ?? SW1;
  const sig = await signRelease(r.signer ?? f.keyA, await f.sr.getAddress(), softwareId, r.seq, version, fileHash, prev);
  return f.sr.connect(r.sender ?? f.keyA).registerRelease(softwareId, r.seq, version, fileHash, prev, sig);
}

async function withApproved() {
  const f = await withSoftware();
  await register(f, { seq: 1 });
  await f.sr.connect(f.sec).approveRelease(releaseKeyOf(SW1, 1));
  return f;
}

describe("SoftwareRegistry", () => {
  it("TEST-CONTRACT-020 registerSoftware happy path", async () => {
    const f = await loadFixture(deployAll);
    await f.pr.connect(f.sec).registerPublisher(PUB1, "NovaSoft Demo Ltd", FP, f.keyA.address);
    await expect(f.sr.connect(f.keyA).registerSoftware(SW1, PUB1, "NovaEditor"))
      .to.emit(f.sr, "SoftwareRegistered")
      .withArgs(SW1, PUB1, "NovaEditor", f.keyA.address);
    const sw = await f.sr.getSoftware(SW1);
    expect(sw.exists).to.equal(true);
    expect(sw.publisherId).to.equal(PUB1);
    expect(sw.name).to.equal("NovaEditor");
    expect(sw.registeredAt).to.equal(await time.latest());
    expect(sw.lastSequence).to.equal(0n);
    expect(sw.lastReleaseKey).to.equal(ZERO32);
    expect(await f.sr.softwareCount()).to.equal(1n);
    expect(await f.sr.softwareIdAt(0)).to.equal(SW1);
    expect(await f.sr.publishers()).to.equal(await f.pr.getAddress());
  });

  it("TEST-CONTRACT-021 SoftwareExists", async () => {
    const f = await loadFixture(withSoftware);
    await expect(f.sr.connect(f.keyA).registerSoftware(SW1, PUB1, "Again"))
      .to.be.revertedWithCustomError(f.sr, "SoftwareExists")
      .withArgs(SW1);
  });

  it("TEST-CONTRACT-022 registerSoftware requires an ACTIVE key of the ACTIVE publisher", async () => {
    const f = await loadFixture(withSoftware);
    await f.pr.connect(f.sec).registerPublisher(PUB2, "Other", FP, f.keyC.address);
    await expect(f.sr.connect(f.other).registerSoftware(SW2, PUB1, "X"))
      .to.be.revertedWithCustomError(f.sr, "NotActivePublisherKey")
      .withArgs(f.other.address, PUB1);
    await expect(f.sr.connect(f.keyA).registerSoftware(SW2, PUB2, "X"))
      .to.be.revertedWithCustomError(f.sr, "NotActivePublisherKey")
      .withArgs(f.keyA.address, PUB2);
    await f.pr.connect(f.sec).suspendPublisher(PUB1);
    await expect(f.sr.connect(f.keyA).registerSoftware(SW2, PUB1, "X")).to.be.revertedWithCustomError(
      f.sr,
      "NotActivePublisherKey",
    );
    await expect(f.sr.connect(f.keyA).registerSoftware(ZERO32, PUB1, "X"))
      .to.be.revertedWithCustomError(f.sr, "InvalidField")
      .withArgs("softwareId");
    for (const name of ["", "n".repeat(65)]) {
      await expect(f.sr.connect(f.keyA).registerSoftware(SW2, PUB1, name))
        .to.be.revertedWithCustomError(f.sr, "InvalidField")
        .withArgs("name");
    }
    const SR = await ethers.getContractFactory("SoftwareRegistry");
    const prAddr = await f.pr.getAddress();
    for (const args of [
      [ethers.ZeroAddress, f.sec.address, prAddr],
      [f.admin.address, ethers.ZeroAddress, prAddr],
      [f.admin.address, f.sec.address, ethers.ZeroAddress],
    ] as const) {
      await expect(SR.deploy(...args)).to.be.revertedWithCustomError(SR, "ZeroAddress");
    }
  });

  it("TEST-CONTRACT-030 registerRelease happy path (signer may differ from sender)", async () => {
    const f = await loadFixture(withSoftware);
    const fileHash = sha("NovaEditor-1.0.0");
    const key = releaseKeyOf(SW1, 1);
    const sig = await signRelease(f.keyB, await f.sr.getAddress(), SW1, 1, "1.0.0", fileHash, ZERO32);
    expect(await f.sr.connect(f.keyA).registerRelease.staticCall(SW1, 1, "1.0.0", fileHash, ZERO32, sig)).to.equal(key);
    await expect(f.sr.connect(f.keyA).registerRelease(SW1, 1, "1.0.0", fileHash, ZERO32, sig))
      .to.emit(f.sr, "ReleaseRegistered")
      .withArgs(key, SW1, 1, "1.0.0", fileHash, ZERO32, f.keyB.address);
    expect(await f.sr.computeReleaseKey(SW1, 1)).to.equal(key);
    const r = await f.sr.getRelease(key);
    expect(r.exists).to.equal(true);
    expect(r.softwareId).to.equal(SW1);
    expect(r.releaseSequence).to.equal(1n);
    expect(r.version).to.equal("1.0.0");
    expect(r.fileHash).to.equal(fileHash);
    expect(r.previousReleaseKey).to.equal(ZERO32);
    expect(r.publisherId).to.equal(PUB1);
    expect(r.signer).to.equal(f.keyB.address);
    expect(r.signature).to.equal(sig);
    expect(r.status).to.equal(ReleaseStatus.PENDING);
    expect(r.registeredAt).to.equal(await time.latest());
    expect(r.approvedAt).to.equal(0n);
    expect(await f.sr.releasesOf(SW1)).to.deep.equal([key]);
    expect(await f.sr.signerHistory(key)).to.deep.equal([f.keyB.address]);
    expect(await f.sr.releaseByFileHash(fileHash)).to.equal(key);
    const sw = await f.sr.getSoftware(SW1);
    expect(sw.lastSequence).to.equal(1n);
    expect(sw.lastReleaseKey).to.equal(key);
  });

  it("TEST-CONTRACT-031 sender must be an ACTIVE key of the owning publisher; field validation", async () => {
    const f = await loadFixture(withSoftware);
    await expect(register(f, { seq: 1, softwareId: SW2 }))
      .to.be.revertedWithCustomError(f.sr, "SoftwareNotFound")
      .withArgs(SW2);
    await expect(register(f, { seq: 1, sender: f.shadow }))
      .to.be.revertedWithCustomError(f.sr, "NotActivePublisherKey")
      .withArgs(f.shadow.address, PUB1);
    await f.pr.connect(f.sec).revokeKey(f.keyB.address, Reason.LOST, ethers.ZeroAddress);
    await expect(register(f, { seq: 1, sender: f.keyB })).to.be.revertedWithCustomError(f.sr, "NotActivePublisherKey");
    for (const version of ["", "v".repeat(65)]) {
      await expect(register(f, { seq: 1, version }))
        .to.be.revertedWithCustomError(f.sr, "InvalidField")
        .withArgs("version");
    }
    await expect(register(f, { seq: 1, fileHash: ZERO32 }))
      .to.be.revertedWithCustomError(f.sr, "InvalidField")
      .withArgs("fileHash");
  });

  it("TEST-CONTRACT-032 SignerNotAuthorized for foreign, unregistered or wrong-digest signatures", async () => {
    const f = await loadFixture(withSoftware);
    await f.pr.connect(f.sec).registerPublisher(PUB2, "Other", FP, f.keyC.address);
    await expect(register(f, { seq: 1, signer: f.shadow }))
      .to.be.revertedWithCustomError(f.sr, "SignerNotAuthorized")
      .withArgs(f.shadow.address);
    await expect(register(f, { seq: 1, signer: f.keyC }))
      .to.be.revertedWithCustomError(f.sr, "SignerNotAuthorized")
      .withArgs(f.keyC.address);
    // signature over a different version: recovers to an unrelated address
    const fileHash = sha("x");
    const sig = await signRelease(f.keyA, await f.sr.getAddress(), SW1, 1, "9.9.9", fileHash, ZERO32);
    await expect(f.sr.connect(f.keyA).registerRelease(SW1, 1, "1.0.0", fileHash, ZERO32, sig)).to.be.revertedWithCustomError(
      f.sr,
      "SignerNotAuthorized",
    );
  });

  it("TEST-CONTRACT-033 malformed signatures give InvalidSignature", async () => {
    const f = await loadFixture(withSoftware);
    const fileHash = sha("m");
    const good = await signRelease(f.keyA, await f.sr.getAddress(), SW1, 1, "1.0.0", fileHash, ZERO32);
    const sig = ethers.Signature.from(good);
    const n = BigInt("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
    const highS = ethers.concat([sig.r, ethers.toBeHex(n - BigInt(sig.s), 32), sig.v === 27 ? "0x1c" : "0x1b"]);
    const badV = ethers.concat([sig.r, sig.s, "0x00"]);
    for (const bad of ["0x", ethers.dataSlice(good, 0, 64), highS, badV, "0x" + "00".repeat(65)]) {
      await expect(f.sr.connect(f.keyA).registerRelease(SW1, 1, "1.0.0", fileHash, ZERO32, bad)).to.be.revertedWithCustomError(
        f.sr,
        "InvalidSignature",
      );
    }
  });

  it("TEST-CONTRACT-034 SequenceNotIncreasing", async () => {
    const f = await loadFixture(withSoftware);
    await expect(register(f, { seq: 0, prev: ZERO32 }))
      .to.be.revertedWithCustomError(f.sr, "SequenceNotIncreasing")
      .withArgs(0, 0);
    await register(f, { seq: 2, prev: ZERO32 }); // gaps are allowed, sequence strictly increasing
    for (const seq of [1, 2]) {
      await expect(register(f, { seq, prev: releaseKeyOf(SW1, 2), fileHash: sha(`other-${seq}`) }))
        .to.be.revertedWithCustomError(f.sr, "SequenceNotIncreasing")
        .withArgs(seq, 2);
    }
  });

  it("TEST-CONTRACT-035 PreviousReleaseMismatch", async () => {
    const f = await loadFixture(withSoftware);
    const bogus = releaseKeyOf(SW1, 42);
    await expect(register(f, { seq: 1, prev: bogus }))
      .to.be.revertedWithCustomError(f.sr, "PreviousReleaseMismatch")
      .withArgs(ZERO32, bogus);
    await register(f, { seq: 1 });
    await expect(register(f, { seq: 2, prev: ZERO32 }))
      .to.be.revertedWithCustomError(f.sr, "PreviousReleaseMismatch")
      .withArgs(releaseKeyOf(SW1, 1), ZERO32);
  });

  it("TEST-CONTRACT-036 FileHashAlreadyRegistered", async () => {
    const f = await loadFixture(withSoftware);
    await register(f, { seq: 1 });
    const dup = sha("NovaEditor-1.0.0");
    await expect(register(f, { seq: 2, fileHash: dup }))
      .to.be.revertedWithCustomError(f.sr, "FileHashAlreadyRegistered")
      .withArgs(dup, releaseKeyOf(SW1, 1));
  });

  it("TEST-CONTRACT-037 approveRelease rules", async () => {
    const f = await loadFixture(withSoftware);
    await register(f, { seq: 1 });
    const key = releaseKeyOf(SW1, 1);
    await expect(f.sr.connect(f.sec).approveRelease(releaseKeyOf(SW1, 9)))
      .to.be.revertedWithCustomError(f.sr, "ReleaseNotFound")
      .withArgs(releaseKeyOf(SW1, 9));
    await f.pr.connect(f.sec).suspendPublisher(PUB1);
    await expect(f.sr.connect(f.sec).approveRelease(key))
      .to.be.revertedWithCustomError(f.sr, "PublisherNotActive")
      .withArgs(PUB1);
    await f.pr.connect(f.sec).reinstatePublisher(PUB1);
    await f.pr.connect(f.sec).revokeKey(f.keyA.address, Reason.COMPROMISED, f.keyB.address);
    await expect(f.sr.connect(f.sec).approveRelease(key))
      .to.be.revertedWithCustomError(f.sr, "SignerNotActive")
      .withArgs(f.keyA.address);

    const g = await loadFixture(withSoftware);
    await register(g, { seq: 1 });
    await expect(g.sr.connect(g.sec).approveRelease(key)).to.emit(g.sr, "ReleaseApproved").withArgs(key, g.sec.address);
    const r = await g.sr.getRelease(key);
    expect(r.status).to.equal(ReleaseStatus.APPROVED);
    expect(r.approvedAt).to.equal(await time.latest());
    expect(r.approvedBy).to.equal(g.sec.address);
    await expect(g.sr.connect(g.sec).approveRelease(key))
      .to.be.revertedWithCustomError(g.sr, "InvalidReleaseStatus")
      .withArgs(key, ReleaseStatus.APPROVED);
  });

  it("TEST-CONTRACT-038 revokeRelease from PENDING and APPROVED; terminal", async () => {
    const f = await loadFixture(withApproved);
    const k1 = releaseKeyOf(SW1, 1);
    await register(f, { seq: 2 });
    const k2 = releaseKeyOf(SW1, 2);
    for (const bad of [Reason.NONE, Reason.PUBLISHER_REVOKED]) {
      await expect(f.sr.connect(f.sec).revokeRelease(k1, bad))
        .to.be.revertedWithCustomError(f.sr, "InvalidRevocationReason")
        .withArgs(bad);
    }
    const tx = await f.sr.connect(f.sec).revokeRelease(k1, Reason.VULNERABLE);
    await expect(tx).to.emit(f.sr, "ReleaseRevoked").withArgs(k1, Reason.VULNERABLE, f.sec.address);
    const block = await ethers.provider.getBlock((await tx.wait())!.blockNumber);
    await f.sr.connect(f.sec).revokeRelease(k2, Reason.OTHER); // from PENDING
    const r = await f.sr.getRelease(k1);
    expect(r.status).to.equal(ReleaseStatus.REVOKED);
    expect(r.revokedAt).to.equal(block!.timestamp);
    expect(r.revokeReason).to.equal(Reason.VULNERABLE);
    expect(r.revokedBy).to.equal(f.sec.address);
    await expect(f.sr.connect(f.sec).revokeRelease(k1, Reason.OTHER))
      .to.be.revertedWithCustomError(f.sr, "InvalidReleaseStatus")
      .withArgs(k1, ReleaseStatus.REVOKED);
    await expect(f.sr.connect(f.sec).approveRelease(k2))
      .to.be.revertedWithCustomError(f.sr, "InvalidReleaseStatus")
      .withArgs(k2, ReleaseStatus.REVOKED);
    await expect(f.sr.connect(f.sec).revokeRelease(releaseKeyOf(SW1, 7), Reason.OTHER)).to.be.revertedWithCustomError(
      f.sr,
      "ReleaseNotFound",
    );
  });

  it("TEST-CONTRACT-039 reSignRelease rules", async () => {
    const f = await loadFixture(withApproved);
    const key = releaseKeyOf(SW1, 1);
    const reg = await f.sr.getAddress();
    const fileHash = sha("NovaEditor-1.0.0");
    const sigB = await signRelease(f.keyB, reg, SW1, 1, "1.0.0", fileHash, ZERO32);
    const sigA = await signRelease(f.keyA, reg, SW1, 1, "1.0.0", fileHash, ZERO32);

    await expect(f.sr.connect(f.keyB).reSignRelease(releaseKeyOf(SW1, 5), sigB)).to.be.revertedWithCustomError(
      f.sr,
      "ReleaseNotFound",
    );
    await expect(f.sr.connect(f.keyA).reSignRelease(key, sigA))
      .to.be.revertedWithCustomError(f.sr, "SameSigner")
      .withArgs(f.keyA.address);
    const shadowSig = await signRelease(f.shadow, reg, SW1, 1, "1.0.0", fileHash, ZERO32);
    await expect(f.sr.connect(f.keyB).reSignRelease(key, shadowSig))
      .to.be.revertedWithCustomError(f.sr, "SignerNotAuthorized")
      .withArgs(f.shadow.address);
    await expect(f.sr.connect(f.keyB).reSignRelease(key, "0x1234")).to.be.revertedWithCustomError(f.sr, "InvalidSignature");

    await f.pr.connect(f.sec).revokeKey(f.keyA.address, Reason.COMPROMISED, f.keyB.address);
    await expect(f.sr.connect(f.keyA).reSignRelease(key, sigB))
      .to.be.revertedWithCustomError(f.sr, "NotActivePublisherKey")
      .withArgs(f.keyA.address, PUB1);
    await expect(f.sr.connect(f.keyB).reSignRelease(key, sigB))
      .to.emit(f.sr, "ReleaseReSigned")
      .withArgs(key, f.keyA.address, f.keyB.address, f.keyB.address);
    const r = await f.sr.getRelease(key);
    expect(r.status).to.equal(ReleaseStatus.PENDING);
    expect(r.signer).to.equal(f.keyB.address);
    expect(r.signature).to.equal(sigB);
    expect(r.approvedAt).to.equal(0n);
    expect(r.approvedBy).to.equal(ethers.ZeroAddress);
    expect(await f.sr.signerHistory(key)).to.deep.equal([f.keyA.address, f.keyB.address]);
    await f.sr.connect(f.sec).approveRelease(key); // re-approval now possible
    await f.sr.connect(f.sec).revokeRelease(key, Reason.VULNERABLE);
    await f.pr.connect(f.sec).addKey(PUB1, f.keyC.address);
    const sigC = await signRelease(f.keyC, reg, SW1, 1, "1.0.0", fileHash, ZERO32);
    await expect(f.sr.connect(f.keyC).reSignRelease(key, sigC))
      .to.be.revertedWithCustomError(f.sr, "InvalidReleaseStatus")
      .withArgs(key, ReleaseStatus.REVOKED);
  });

  it("TEST-CONTRACT-040 views: releasesOf, latestApproved, releaseByFileHash", async () => {
    const f = await loadFixture(withApproved);
    const k1 = releaseKeyOf(SW1, 1);
    const k2 = releaseKeyOf(SW1, 2);
    expect(await f.sr.latestApproved(SW2)).to.equal(ZERO32);
    await register(f, { seq: 2 });
    expect(await f.sr.latestApproved(SW1)).to.equal(k1); // skips PENDING
    await f.sr.connect(f.sec).approveRelease(k2);
    expect(await f.sr.latestApproved(SW1)).to.equal(k2);
    await f.sr.connect(f.sec).revokeRelease(k2, Reason.VULNERABLE);
    expect(await f.sr.latestApproved(SW1)).to.equal(k1); // skips REVOKED
    await f.sr.connect(f.sec).revokeRelease(k1, Reason.VULNERABLE);
    expect(await f.sr.latestApproved(SW1)).to.equal(ZERO32);
    await register(f, { seq: 3 }); // provenance links to the last *registered* release, even if revoked
    expect((await f.sr.getRelease(releaseKeyOf(SW1, 3))).previousReleaseKey).to.equal(k2);
    expect(await f.sr.releasesOf(SW1)).to.deep.equal([k1, k2, releaseKeyOf(SW1, 3)]);
    expect(await f.sr.releaseByFileHash(sha("unknown"))).to.equal(ZERO32);
    expect((await f.sr.getRelease(releaseKeyOf(SW2, 1))).exists).to.equal(false);
    expect(await f.sr.releasesOf(SW2)).to.deep.equal([]);
  });

  it("TEST-CONTRACT-041 releaseDigest equals the independent TS implementation and the frozen vector", async () => {
    const f = await loadFixture(withSoftware);
    const reg = await f.sr.getAddress();
    const cid = await chainId();
    const args = [SW1, 1, "1.0.0", sha("NovaEditor-1.0.0"), ZERO32] as const;
    const onChain = await f.sr.releaseDigest(...args);
    expect(onChain).to.equal(releaseDigestTs(cid, reg, ...args));
    // domain separation: another chain id or registry address gives a different digest
    expect(releaseDigestTs(1n, reg, ...args)).to.not.equal(onChain);
    expect(releaseDigestTs(cid, f.other.address, ...args)).to.not.equal(onChain);
    // a signature made for this registry is rejected by a second deployment
    const sr2 = await (await ethers.getContractFactory("SoftwareRegistry")).deploy(
      f.admin.address,
      f.sec.address,
      await f.pr.getAddress(),
    );
    await sr2.connect(f.keyA).registerSoftware(SW1, PUB1, "NovaEditor");
    const sig = await signRelease(f.keyA, reg, ...args);
    await expect(sr2.connect(f.keyA).registerRelease(...args, sig)).to.be.revertedWithCustomError(sr2, "SignerNotAuthorized");

    // frozen cross-language vector (packages/blockos_core/tests/vectors/crypto.v1.json, T-M1-09)
    const vectorPath = path.resolve(__dirname, "../../packages/blockos_core/tests/vectors/crypto.v1.json");
    const vectors = JSON.parse(fs.readFileSync(vectorPath, "utf8"));
    const code = await ethers.provider.getCode(reg);
    for (const v of vectors.releaseDigest) {
      await network.provider.send("hardhat_setCode", [v.inputs.softwareRegistry, code]);
      const at = await ethers.getContractAt("SoftwareRegistry", v.inputs.softwareRegistry);
      expect(BigInt(v.inputs.chainId)).to.equal(cid);
      const digest = await at.releaseDigest(
        v.inputs.softwareId,
        v.inputs.releaseSequence,
        v.inputs.version,
        v.inputs.fileHash,
        v.inputs.previousReleaseKey,
      );
      expect(digest).to.equal(v.digest);
      expect(ethers.hashMessage(ethers.getBytes(digest))).to.equal(v.ethSignedMessageHash);
    }
    for (const v of vectors.releaseKey) {
      expect(await f.sr.computeReleaseKey(v.softwareId, v.releaseSequence)).to.equal(v.releaseKey);
    }
  });

  it("TEST-CONTRACT-042 verifySoftware returns every code in the frozen check order", async () => {
    const f = await loadFixture(withApproved);
    const k1 = releaseKeyOf(SW1, 1);
    const h1 = sha("NovaEditor-1.0.0");
    const bad = sha("tampered");
    const v = (key: string, hash: string, installed = 0) => f.sr.verifySoftware(key, hash, installed);

    expect(await v(k1, h1)).to.equal(Code.TRUSTED);
    expect(await v(k1, h1, 1)).to.equal(Code.TRUSTED); // reinstall
    expect(await v(releaseKeyOf(SW1, 99), h1)).to.equal(Code.UNKNOWN_RELEASE);
    expect(await v(k1, bad)).to.equal(Code.HASH_MISMATCH);
    expect(await v(k1, h1, 2)).to.equal(Code.DOWNGRADE);
    expect(await v(k1, bad, 2)).to.equal(Code.HASH_MISMATCH); // 5b before 6

    await register(f, { seq: 2 });
    const k2 = releaseKeyOf(SW1, 2);
    const h2 = sha("NovaEditor-1.1.0");
    expect(await v(k2, h2)).to.equal(Code.NOT_APPROVED);
    expect(await v(k2, bad)).to.equal(Code.NOT_APPROVED); // 2 before 5b

    await f.pr.connect(f.sec).suspendPublisher(PUB1);
    expect(await v(k1, h1)).to.equal(Code.PUBLISHER_SUSPENDED);
    expect(await v(k2, h2)).to.equal(Code.NOT_APPROVED); // release status before publisher status
    await f.pr.connect(f.sec).reinstatePublisher(PUB1);

    await f.pr.connect(f.sec).revokeKey(f.keyA.address, Reason.COMPROMISED, f.keyB.address);
    expect(await v(k1, h1)).to.equal(Code.KEY_REVOKED);
    expect(await v(k1, bad, 5)).to.equal(Code.KEY_REVOKED); // 4 before 5b and 6

    await f.sr.connect(f.sec).revokeRelease(k1, Reason.VULNERABLE);
    expect(await v(k1, h1)).to.equal(Code.RELEASE_REVOKED); // 2 before 4

    const g = await loadFixture(withApproved);
    await g.pr.connect(g.sec).revokePublisher(PUB1);
    expect(await g.sr.verifySoftware(k1, h1, 0)).to.equal(Code.PUBLISHER_REVOKED); // 3 before 4
  });
});
