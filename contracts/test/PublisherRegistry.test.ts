import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-toolbox/network-helpers";
import {
  AGENT_ROLE,
  FP,
  KeyStatus,
  LOCKED_ROLE,
  PUB1,
  PUB2,
  PUBLISHER_ROLE,
  PublisherStatus,
  Reason,
  SECURITY_ADMIN_ROLE,
  deployAll,
} from "./helpers";

async function registered() {
  const f = await deployAll();
  await f.pr.connect(f.sec).registerPublisher(PUB1, "NovaSoft Demo Ltd", FP, f.keyA.address);
  return f;
}

describe("PublisherRegistry", () => {
  it("TEST-CONTRACT-001 registerPublisher: storage, events, role", async () => {
    const { pr, sec, keyA } = await loadFixture(deployAll);
    await expect(pr.connect(sec).registerPublisher(PUB1, "NovaSoft Demo Ltd", FP, keyA.address))
      .to.emit(pr, "PublisherRegistered")
      .withArgs(PUB1, "NovaSoft Demo Ltd", FP, keyA.address, sec.address)
      .and.to.emit(pr, "KeyAdded")
      .withArgs(PUB1, keyA.address, sec.address);
    const p = await pr.getPublisher(PUB1);
    expect(p.exists).to.equal(true);
    expect(p.publisherId).to.equal(PUB1);
    expect(p.name).to.equal("NovaSoft Demo Ltd");
    expect(p.certFingerprint).to.equal(FP);
    expect(p.status).to.equal(PublisherStatus.ACTIVE);
    expect(p.registeredAt).to.equal(await time.latest());
    expect(p.statusChangedAt).to.equal(p.registeredAt);
    const k = await pr.getKey(keyA.address);
    expect(k.exists).to.equal(true);
    expect(k.publisherId).to.equal(PUB1);
    expect(k.status).to.equal(KeyStatus.ACTIVE);
    expect(k.reason).to.equal(Reason.NONE);
    expect(await pr.hasRole(PUBLISHER_ROLE, keyA.address)).to.equal(true);
    expect(await pr.keysOf(PUB1)).to.deep.equal([keyA.address]);
    expect(await pr.publisherCount()).to.equal(1n);
    expect(await pr.publisherIdAt(0)).to.equal(PUB1);
    expect((await pr.getPublisher(PUB2)).exists).to.equal(false);
  });

  it("TEST-CONTRACT-002 PublisherExists", async () => {
    const { pr, sec, keyB } = await loadFixture(registered);
    await expect(pr.connect(sec).registerPublisher(PUB1, "Again", FP, keyB.address))
      .to.be.revertedWithCustomError(pr, "PublisherExists")
      .withArgs(PUB1);
  });

  it("TEST-CONTRACT-003 suspend and reinstate transitions", async () => {
    const { pr, sec, keyA } = await loadFixture(registered);
    await expect(pr.connect(sec).suspendPublisher(PUB1)).to.emit(pr, "PublisherSuspended").withArgs(PUB1, sec.address);
    expect((await pr.getPublisher(PUB1)).status).to.equal(PublisherStatus.SUSPENDED);
    expect((await pr.getKey(keyA.address)).status).to.equal(KeyStatus.ACTIVE);
    expect(await pr.hasRole(PUBLISHER_ROLE, keyA.address)).to.equal(true);
    expect(await pr.isActiveKeyOf(keyA.address, PUB1)).to.equal(false);
    await expect(pr.connect(sec).suspendPublisher(PUB1))
      .to.be.revertedWithCustomError(pr, "InvalidPublisherStatus")
      .withArgs(PUB1, PublisherStatus.SUSPENDED);
    await expect(pr.connect(sec).reinstatePublisher(PUB1))
      .to.emit(pr, "PublisherReinstated")
      .withArgs(PUB1, sec.address);
    expect((await pr.getPublisher(PUB1)).status).to.equal(PublisherStatus.ACTIVE);
    expect(await pr.isActiveKeyOf(keyA.address, PUB1)).to.equal(true);
    await expect(pr.connect(sec).reinstatePublisher(PUB1))
      .to.be.revertedWithCustomError(pr, "InvalidPublisherStatus")
      .withArgs(PUB1, PublisherStatus.ACTIVE);
    await expect(pr.connect(sec).suspendPublisher(PUB2)).to.be.revertedWithCustomError(pr, "PublisherNotFound");
    await expect(pr.connect(sec).reinstatePublisher(PUB2)).to.be.revertedWithCustomError(pr, "PublisherNotFound");
  });

  it("TEST-CONTRACT-004 revokePublisher revokes every key and is terminal", async () => {
    const { pr, sec, keyA, keyB, keyC } = await loadFixture(registered);
    await pr.connect(sec).addKey(PUB1, keyB.address);
    await pr.connect(sec).addKey(PUB1, keyC.address);
    await pr.connect(sec).revokeKey(keyC.address, Reason.LOST, ethers.ZeroAddress);
    const tx = await pr.connect(sec).revokePublisher(PUB1);
    await expect(tx)
      .to.emit(pr, "KeyRevoked")
      .withArgs(PUB1, keyA.address, Reason.PUBLISHER_REVOKED, ethers.ZeroAddress, (v: bigint) => v > 0n, sec.address);
    await expect(tx).to.emit(pr, "PublisherRevoked").withArgs(PUB1, sec.address);
    for (const k of [keyA, keyB]) {
      const rec = await pr.getKey(k.address);
      expect(rec.status).to.equal(KeyStatus.REVOKED);
      expect(rec.reason).to.equal(Reason.PUBLISHER_REVOKED);
      expect(await pr.hasRole(PUBLISHER_ROLE, k.address)).to.equal(false);
    }
    expect((await pr.getKey(keyC.address)).reason).to.equal(Reason.LOST); // already-revoked key untouched
    expect((await pr.getPublisher(PUB1)).status).to.equal(PublisherStatus.REVOKED);
    for (const call of [
      () => pr.connect(sec).revokePublisher(PUB1),
      () => pr.connect(sec).suspendPublisher(PUB1),
      () => pr.connect(sec).reinstatePublisher(PUB1),
      () => pr.connect(sec).addKey(PUB1, ethers.Wallet.createRandom().address),
    ]) {
      await expect(call())
        .to.be.revertedWithCustomError(pr, "InvalidPublisherStatus")
        .withArgs(PUB1, PublisherStatus.REVOKED);
    }
    await expect(pr.connect(sec).revokePublisher(PUB2)).to.be.revertedWithCustomError(pr, "PublisherNotFound");
  });

  it("TEST-CONTRACT-005 only SECURITY_ADMIN_ROLE can call admin functions", async () => {
    const { pr, sr, aa, other, keyA, keyB } = await loadFixture(registered);
    const denied = [
      () => pr.connect(other).registerPublisher(PUB2, "ShadowWare", FP, other.address),
      () => pr.connect(keyA).registerPublisher(PUB2, "Self", FP, keyB.address),
      () => pr.connect(other).addKey(PUB1, keyB.address),
      () => pr.connect(other).revokeKey(keyA.address, Reason.COMPROMISED, ethers.ZeroAddress),
      () => pr.connect(other).suspendPublisher(PUB1),
      () => pr.connect(other).reinstatePublisher(PUB1),
      () => pr.connect(other).revokePublisher(PUB1),
    ];
    for (const call of denied) {
      await expect(call()).to.be.revertedWithCustomError(pr, "AccessControlUnauthorizedAccount");
    }
    await expect(pr.connect(other).registerPublisher(PUB2, "ShadowWare", FP, other.address))
      .to.be.revertedWithCustomError(pr, "AccessControlUnauthorizedAccount")
      .withArgs(other.address, SECURITY_ADMIN_ROLE);
    await expect(sr.connect(other).approveRelease(ethers.ZeroHash))
      .to.be.revertedWithCustomError(sr, "AccessControlUnauthorizedAccount")
      .withArgs(other.address, SECURITY_ADMIN_ROLE);
    await expect(sr.connect(other).revokeRelease(ethers.ZeroHash, Reason.VULNERABLE)).to.be.revertedWithCustomError(
      sr,
      "AccessControlUnauthorizedAccount",
    );
    await expect(aa.connect(other).enrollDevice(PUB1, other.address))
      .to.be.revertedWithCustomError(aa, "AccessControlUnauthorizedAccount")
      .withArgs(other.address, SECURITY_ADMIN_ROLE);
    await expect(aa.connect(other).unenrollDevice(PUB1)).to.be.revertedWithCustomError(
      aa,
      "AccessControlUnauthorizedAccount",
    );
  });

  it("TEST-CONTRACT-006 PUBLISHER_ROLE and AGENT_ROLE cannot be granted manually", async () => {
    const { pr, aa, admin, sec, other } = await loadFixture(deployAll);
    expect(await pr.getRoleAdmin(PUBLISHER_ROLE)).to.equal(LOCKED_ROLE);
    expect(await aa.getRoleAdmin(AGENT_ROLE)).to.equal(LOCKED_ROLE);
    for (const who of [admin, sec]) {
      await expect(pr.connect(who).grantRole(PUBLISHER_ROLE, other.address))
        .to.be.revertedWithCustomError(pr, "AccessControlUnauthorizedAccount")
        .withArgs(who.address, LOCKED_ROLE);
      await expect(aa.connect(who).grantRole(AGENT_ROLE, other.address))
        .to.be.revertedWithCustomError(aa, "AccessControlUnauthorizedAccount")
        .withArgs(who.address, LOCKED_ROLE);
    }
    // the default admin can still manage SECURITY_ADMIN_ROLE (docs/03 section 2)
    await pr.connect(admin).grantRole(SECURITY_ADMIN_ROLE, other.address);
    expect(await pr.hasRole(SECURITY_ADMIN_ROLE, other.address)).to.equal(true);
  });

  it("TEST-CONTRACT-007 InvalidField and ZeroAddress validations", async () => {
    const { pr, sec, keyA, admin } = await loadFixture(deployAll);
    await expect(pr.connect(sec).registerPublisher(ethers.ZeroHash, "N", FP, keyA.address))
      .to.be.revertedWithCustomError(pr, "InvalidField")
      .withArgs("publisherId");
    await expect(pr.connect(sec).registerPublisher(PUB1, "", FP, keyA.address))
      .to.be.revertedWithCustomError(pr, "InvalidField")
      .withArgs("name");
    await expect(pr.connect(sec).registerPublisher(PUB1, "x".repeat(65), FP, keyA.address))
      .to.be.revertedWithCustomError(pr, "InvalidField")
      .withArgs("name");
    await expect(pr.connect(sec).registerPublisher(PUB1, "N", FP, ethers.ZeroAddress)).to.be.revertedWithCustomError(
      pr,
      "ZeroAddress",
    );
    await pr.connect(sec).registerPublisher(PUB1, "x".repeat(64), ethers.ZeroHash, keyA.address); // limits inclusive
    await expect(pr.connect(sec).addKey(PUB1, ethers.ZeroAddress)).to.be.revertedWithCustomError(pr, "ZeroAddress");
    const PR = await ethers.getContractFactory("PublisherRegistry");
    await expect(PR.deploy(ethers.ZeroAddress, sec.address)).to.be.revertedWithCustomError(PR, "ZeroAddress");
    await expect(PR.deploy(admin.address, ethers.ZeroAddress)).to.be.revertedWithCustomError(PR, "ZeroAddress");
  });

  it("TEST-CONTRACT-010 addKey: role, suspended publisher allowed, TooManyKeys", async () => {
    const { pr, sec, keyB } = await loadFixture(registered);
    await expect(pr.connect(sec).addKey(PUB1, keyB.address)).to.emit(pr, "KeyAdded").withArgs(PUB1, keyB.address, sec.address);
    expect(await pr.hasRole(PUBLISHER_ROLE, keyB.address)).to.equal(true);
    await expect(pr.connect(sec).addKey(PUB2, ethers.Wallet.createRandom().address))
      .to.be.revertedWithCustomError(pr, "PublisherNotFound")
      .withArgs(PUB2);
    await pr.connect(sec).suspendPublisher(PUB1);
    await pr.connect(sec).addKey(PUB1, ethers.Wallet.createRandom().address); // SUSPENDED: allowed
    for (let i = (await pr.keysOf(PUB1)).length; i < 16; i++) {
      await pr.connect(sec).addKey(PUB1, ethers.Wallet.createRandom().address);
    }
    expect((await pr.keysOf(PUB1)).length).to.equal(16);
    await expect(pr.connect(sec).addKey(PUB1, ethers.Wallet.createRandom().address))
      .to.be.revertedWithCustomError(pr, "TooManyKeys")
      .withArgs(PUB1);
  });

  it("TEST-CONTRACT-011 revokeKey: reason and replacement rules, role revoked", async () => {
    const { pr, sec, keyA, keyB, keyC, other } = await loadFixture(registered);
    await pr.connect(sec).addKey(PUB1, keyB.address);
    await pr.connect(sec).registerPublisher(PUB2, "Other Pub", FP, keyC.address);

    await expect(pr.connect(sec).revokeKey(other.address, Reason.COMPROMISED, ethers.ZeroAddress))
      .to.be.revertedWithCustomError(pr, "KeyNotFound")
      .withArgs(other.address);
    for (const bad of [Reason.NONE, Reason.PUBLISHER_REVOKED]) {
      await expect(pr.connect(sec).revokeKey(keyA.address, bad, ethers.ZeroAddress))
        .to.be.revertedWithCustomError(pr, "InvalidRevocationReason")
        .withArgs(bad);
    }
    for (const bad of [other.address, keyC.address, keyA.address]) {
      await expect(pr.connect(sec).revokeKey(keyA.address, Reason.COMPROMISED, bad))
        .to.be.revertedWithCustomError(pr, "InvalidReplacementKey")
        .withArgs(bad);
    }

    const tx = await pr.connect(sec).revokeKey(keyA.address, Reason.COMPROMISED, keyB.address);
    await expect(tx)
      .to.emit(pr, "KeyRevoked")
      .withArgs(PUB1, keyA.address, Reason.COMPROMISED, keyB.address, (v: bigint) => v > 0n, sec.address);
    const k = await pr.getKey(keyA.address);
    expect(k.status).to.equal(KeyStatus.REVOKED);
    expect(k.revokedAt).to.equal(await time.latest());
    expect(k.reason).to.equal(Reason.COMPROMISED);
    expect(k.replacement).to.equal(keyB.address);
    expect(await pr.hasRole(PUBLISHER_ROLE, keyA.address)).to.equal(false);
    await expect(pr.connect(sec).revokeKey(keyA.address, Reason.LOST, ethers.ZeroAddress))
      .to.be.revertedWithCustomError(pr, "KeyNotActive")
      .withArgs(keyA.address);
    // a revoked key is not a valid replacement
    await expect(pr.connect(sec).revokeKey(keyB.address, Reason.ROTATED, keyA.address))
      .to.be.revertedWithCustomError(pr, "InvalidReplacementKey")
      .withArgs(keyA.address);
    await pr.connect(sec).revokeKey(keyB.address, Reason.ROTATED, ethers.ZeroAddress); // zero replacement allowed
    expect((await pr.getKey(keyB.address)).replacement).to.equal(ethers.ZeroAddress);
  });

  it("TEST-CONTRACT-012 keysOf keeps the full history", async () => {
    const { pr, sec, keyA, keyB, keyC } = await loadFixture(registered);
    await pr.connect(sec).addKey(PUB1, keyB.address);
    await pr.connect(sec).revokeKey(keyA.address, Reason.COMPROMISED, keyB.address);
    await pr.connect(sec).addKey(PUB1, keyC.address);
    await pr.connect(sec).revokeKey(keyB.address, Reason.ROTATED, keyC.address);
    expect(await pr.keysOf(PUB1)).to.deep.equal([keyA.address, keyB.address, keyC.address]);
    expect((await pr.getKey(keyA.address)).exists).to.equal(true);
  });

  it("TEST-CONTRACT-013 a key belongs to at most one publisher, ever", async () => {
    const { pr, sec, keyA, keyB } = await loadFixture(registered);
    await expect(pr.connect(sec).registerPublisher(PUB2, "Other", FP, keyA.address))
      .to.be.revertedWithCustomError(pr, "KeyAlreadyRegistered")
      .withArgs(keyA.address);
    await pr.connect(sec).registerPublisher(PUB2, "Other", FP, keyB.address);
    await expect(pr.connect(sec).addKey(PUB2, keyA.address))
      .to.be.revertedWithCustomError(pr, "KeyAlreadyRegistered")
      .withArgs(keyA.address);
    await pr.connect(sec).addKey(PUB1, (await ethers.getSigners())[9].address);
    await pr.connect(sec).revokeKey(keyA.address, Reason.LOST, ethers.ZeroAddress);
    await expect(pr.connect(sec).addKey(PUB1, keyA.address)).to.be.revertedWithCustomError(pr, "KeyAlreadyRegistered");
  });

  it("TEST-CONTRACT-014 isActiveKeyOf truth table", async () => {
    const { pr, sec, keyA, keyB, keyC, other } = await loadFixture(registered);
    await pr.connect(sec).addKey(PUB1, keyB.address);
    await pr.connect(sec).registerPublisher(PUB2, "Other", FP, keyC.address);
    expect(await pr.isActiveKeyOf(keyA.address, PUB1)).to.equal(true);
    expect(await pr.isActiveKeyOf(other.address, PUB1)).to.equal(false); // unknown key
    expect(await pr.isActiveKeyOf(keyC.address, PUB1)).to.equal(false); // other publisher's key
    await pr.connect(sec).revokeKey(keyB.address, Reason.LOST, ethers.ZeroAddress);
    expect(await pr.isActiveKeyOf(keyB.address, PUB1)).to.equal(false); // revoked key
    await pr.connect(sec).suspendPublisher(PUB1);
    expect(await pr.isActiveKeyOf(keyA.address, PUB1)).to.equal(false); // suspended publisher
    await pr.connect(sec).reinstatePublisher(PUB1);
    expect(await pr.isActiveKeyOf(keyA.address, PUB1)).to.equal(true);
  });
});
