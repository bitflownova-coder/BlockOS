import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-toolbox/network-helpers";
import {
  AGENT_ROLE,
  Code,
  DEV1,
  DEV2,
  DeviceStatus,
  SW1,
  ZERO32,
  batchIdOf,
  deployAll,
  installationIdOf,
  releaseKeyOf,
  sha,
} from "./helpers";

async function enrolled() {
  const f = await deployAll();
  await f.aa.connect(f.sec).enrollDevice(DEV1, f.agent1.address);
  await f.aa.connect(f.sec).enrollDevice(DEV2, f.agent2.address);
  return f;
}

type F = Awaited<ReturnType<typeof enrolled>>;

interface B {
  first: number;
  last: number;
  count?: number;
  prev?: string;
  root?: string;
  chain?: string;
  epoch?: number;
  id?: string;
  device?: string;
}

const root = (n: number) => sha(`root-${n}`);
const chainHash = (n: number) => sha(`chain-${n}`);

function anchor(f: F, b: B, sender = f.agent1) {
  const device = b.device ?? DEV1;
  return f.aa
    .connect(sender)
    .anchorAuditBatch(
      b.id ?? batchIdOf(device, b.epoch ?? 1, b.first),
      device,
      b.root ?? root(b.first),
      b.count ?? b.last - b.first + 1,
      b.first,
      b.last,
      b.chain ?? chainHash(b.last),
      b.prev ?? ZERO32,
    );
}

describe("AuditAnchor", () => {
  it("TEST-CONTRACT-050 enrollDevice: epoch 1, AGENT_ROLE, validations", async () => {
    const f = await loadFixture(deployAll);
    await expect(f.aa.connect(f.sec).enrollDevice(DEV1, f.agent1.address))
      .to.emit(f.aa, "DeviceEnrolled")
      .withArgs(DEV1, f.agent1.address, 1, f.sec.address);
    const d = await f.aa.getDevice(DEV1);
    expect(d.exists).to.equal(true);
    expect(d.deviceId).to.equal(DEV1);
    expect(d.agent).to.equal(f.agent1.address);
    expect(d.status).to.equal(DeviceStatus.ACTIVE);
    expect(d.epoch).to.equal(1n);
    expect(d.enrolledAt).to.equal(await time.latest());
    expect(d.lastRoot).to.equal(ZERO32);
    expect(d.lastSeq).to.equal(0n);
    expect(await f.aa.hasRole(AGENT_ROLE, f.agent1.address)).to.equal(true);
    expect(await f.aa.deviceOfAgent(f.agent1.address)).to.equal(DEV1);
    expect(await f.aa.deviceCount()).to.equal(1n);
    expect(await f.aa.deviceIdAt(0)).to.equal(DEV1);
    await expect(f.aa.connect(f.sec).enrollDevice(ZERO32, f.agent2.address))
      .to.be.revertedWithCustomError(f.aa, "InvalidField")
      .withArgs("deviceId");
    await expect(f.aa.connect(f.sec).enrollDevice(DEV2, ethers.ZeroAddress)).to.be.revertedWithCustomError(
      f.aa,
      "ZeroAddress",
    );
    await expect(f.aa.connect(f.sec).enrollDevice(DEV1, f.agent2.address))
      .to.be.revertedWithCustomError(f.aa, "DeviceAlreadyEnrolled")
      .withArgs(DEV1);
    const AA = await ethers.getContractFactory("AuditAnchor");
    await expect(AA.deploy(ethers.ZeroAddress, f.sec.address)).to.be.revertedWithCustomError(AA, "ZeroAddress");
    await expect(AA.deploy(f.admin.address, ethers.ZeroAddress)).to.be.revertedWithCustomError(AA, "ZeroAddress");
  });

  it("TEST-CONTRACT-051 unenrollDevice; later anchors and installs revert", async () => {
    const f = await loadFixture(enrolled);
    await expect(f.aa.connect(f.sec).unenrollDevice(DEV1))
      .to.emit(f.aa, "DeviceUnenrolled")
      .withArgs(DEV1, f.agent1.address, 1, f.sec.address);
    const d = await f.aa.getDevice(DEV1);
    expect(d.status).to.equal(DeviceStatus.UNENROLLED);
    expect(d.unenrolledAt).to.equal(await time.latest());
    expect(await f.aa.hasRole(AGENT_ROLE, f.agent1.address)).to.equal(false);
    await expect(anchor(f, { first: 1, last: 1 }))
      .to.be.revertedWithCustomError(f.aa, "AccessControlUnauthorizedAccount")
      .withArgs(f.agent1.address, AGENT_ROLE);
    // a sender that still holds AGENT_ROLE (another device's agent) hits the device status check
    await expect(anchor(f, { first: 1, last: 1 }, f.agent2))
      .to.be.revertedWithCustomError(f.aa, "DeviceNotActive")
      .withArgs(DEV1);
    await expect(
      f.aa.connect(f.agent2).recordInstallation(DEV1, releaseKeyOf(SW1, 1), Code.TRUSTED, sha("n")),
    ).to.be.revertedWithCustomError(f.aa, "DeviceNotActive");
    await expect(f.aa.connect(f.sec).unenrollDevice(DEV1))
      .to.be.revertedWithCustomError(f.aa, "DeviceNotActive")
      .withArgs(DEV1);
    const unknown = ethers.encodeBytes32String("NOPE");
    await expect(f.aa.connect(f.sec).unenrollDevice(unknown))
      .to.be.revertedWithCustomError(f.aa, "DeviceNotFound")
      .withArgs(unknown);
  });

  it("TEST-CONTRACT-052 re-enrolment starts a new epoch; agent addresses are never reused", async () => {
    const f = await loadFixture(enrolled);
    await anchor(f, { first: 1, last: 10 });
    const oldBatch = batchIdOf(DEV1, 1, 1);
    await f.aa.connect(f.sec).unenrollDevice(DEV1);
    await expect(f.aa.connect(f.sec).enrollDevice(DEV1, f.agent1.address))
      .to.be.revertedWithCustomError(f.aa, "AgentAddressInUse")
      .withArgs(f.agent1.address);
    await expect(f.aa.connect(f.sec).enrollDevice(DEV1, f.agent2.address))
      .to.be.revertedWithCustomError(f.aa, "AgentAddressInUse")
      .withArgs(f.agent2.address);
    const fresh = f.signers[9];
    await expect(f.aa.connect(f.sec).enrollDevice(DEV1, fresh.address))
      .to.emit(f.aa, "DeviceEnrolled")
      .withArgs(DEV1, fresh.address, 2, f.sec.address);
    const d = await f.aa.getDevice(DEV1);
    expect(d.epoch).to.equal(2n);
    expect(d.lastRoot).to.equal(ZERO32);
    expect(d.lastSeq).to.equal(0n);
    expect(d.batchCount).to.equal(0n);
    expect(await f.aa.deviceCount()).to.equal(2n); // re-enrolment does not add a new device id
    expect(await f.aa.batchesOf(DEV1, 1)).to.deep.equal([oldBatch]); // earlier epoch stays queryable
    // sequences restart at 1 in the new epoch
    await f.aa
      .connect(fresh)
      .anchorAuditBatch(batchIdOf(DEV1, 2, 1), DEV1, root(1001), 1, 1, 1, chainHash(1001), ZERO32);
    expect(await f.aa.batchesOf(DEV1, 2)).to.deep.equal([batchIdOf(DEV1, 2, 1)]);
  });

  it("TEST-CONTRACT-053 anchors three linked batches", async () => {
    const f = await loadFixture(enrolled);
    const ids: string[] = [];
    let prev = ZERO32;
    for (const [first, last] of [
      [1, 100],
      [101, 200],
      [201, 250],
    ]) {
      const id = batchIdOf(DEV1, 1, first);
      ids.push(id);
      expect(await f.aa.computeBatchId(DEV1, 1, first)).to.equal(id);
      await expect(anchor(f, { first, last, prev }))
        .to.emit(f.aa, "BatchAnchored")
        .withArgs(id, DEV1, 1, root(first), first, last, last - first + 1, chainHash(last), prev);
      const b = await f.aa.getBatch(id);
      expect(b.exists).to.equal(true);
      expect(b.deviceId).to.equal(DEV1);
      expect(b.epoch).to.equal(1n);
      expect(b.merkleRoot).to.equal(root(first));
      expect(b.eventCount).to.equal(BigInt(last - first + 1));
      expect(b.firstSeq).to.equal(BigInt(first));
      expect(b.lastSeq).to.equal(BigInt(last));
      expect(b.lastChainHash).to.equal(chainHash(last));
      expect(b.previousBatchRoot).to.equal(prev);
      expect(b.anchoredAt).to.equal(await time.latest());
      prev = root(first);
    }
    const d = await f.aa.getDevice(DEV1);
    expect(d.lastRoot).to.equal(root(201));
    expect(d.lastSeq).to.equal(250n);
    expect(d.batchCount).to.equal(3n);
    expect(await f.aa.batchesOf(DEV1, 1)).to.deep.equal(ids);
    expect((await f.aa.getBatch(sha("nope"))).exists).to.equal(false);
  });

  it("TEST-CONTRACT-054 BatchExists is reported before continuity checks", async () => {
    const f = await loadFixture(enrolled);
    await anchor(f, { first: 1, last: 100 });
    await expect(anchor(f, { first: 1, last: 100 }))
      .to.be.revertedWithCustomError(f.aa, "BatchExists")
      .withArgs(batchIdOf(DEV1, 1, 1));
    await expect(anchor(f, { first: 1, last: 100, root: sha("different") })).to.be.revertedWithCustomError(
      f.aa,
      "BatchExists",
    );
  });

  it("TEST-CONTRACT-055 sender binding: SenderNotDeviceAgent, AGENT_ROLE, DeviceNotFound", async () => {
    const f = await loadFixture(enrolled);
    await expect(anchor(f, { first: 1, last: 1 }, f.agent2))
      .to.be.revertedWithCustomError(f.aa, "SenderNotDeviceAgent")
      .withArgs(f.agent2.address, DEV1);
    await expect(anchor(f, { first: 1, last: 1 }, f.other))
      .to.be.revertedWithCustomError(f.aa, "AccessControlUnauthorizedAccount")
      .withArgs(f.other.address, AGENT_ROLE);
    const unknown = ethers.encodeBytes32String("GHOST");
    await expect(anchor(f, { first: 1, last: 1, device: unknown }))
      .to.be.revertedWithCustomError(f.aa, "DeviceNotFound")
      .withArgs(unknown);
  });

  it("TEST-CONTRACT-056 SequenceDiscontinuity and PreviousRootMismatch", async () => {
    const f = await loadFixture(enrolled);
    await expect(anchor(f, { first: 2, last: 5 }))
      .to.be.revertedWithCustomError(f.aa, "SequenceDiscontinuity")
      .withArgs(1, 2);
    await expect(anchor(f, { first: 1, last: 3, prev: sha("wrong") }))
      .to.be.revertedWithCustomError(f.aa, "PreviousRootMismatch")
      .withArgs(ZERO32, sha("wrong"));
    await anchor(f, { first: 1, last: 3 });
    await expect(anchor(f, { first: 5, last: 6, prev: root(1) }))
      .to.be.revertedWithCustomError(f.aa, "SequenceDiscontinuity")
      .withArgs(4, 5);
    await expect(anchor(f, { first: 4, last: 6, prev: ZERO32 }))
      .to.be.revertedWithCustomError(f.aa, "PreviousRootMismatch")
      .withArgs(root(1), ZERO32);
  });

  it("TEST-CONTRACT-057 InvalidBatchId, InvalidBatchRange, zero hashes", async () => {
    const f = await loadFixture(enrolled);
    const wrongId = batchIdOf(DEV1, 2, 1);
    await expect(anchor(f, { first: 1, last: 1, id: wrongId }))
      .to.be.revertedWithCustomError(f.aa, "InvalidBatchId")
      .withArgs(batchIdOf(DEV1, 1, 1), wrongId);
    await expect(anchor(f, { first: 1, last: 1, root: ZERO32 }))
      .to.be.revertedWithCustomError(f.aa, "InvalidField")
      .withArgs("merkleRoot");
    await expect(anchor(f, { first: 1, last: 1, chain: ZERO32 }))
      .to.be.revertedWithCustomError(f.aa, "InvalidField")
      .withArgs("lastChainHash");
    await expect(anchor(f, { first: 5, last: 4, count: 0 }))
      .to.be.revertedWithCustomError(f.aa, "InvalidBatchRange")
      .withArgs(5, 4, 0);
    await expect(anchor(f, { first: 1, last: 10, count: 9 }))
      .to.be.revertedWithCustomError(f.aa, "InvalidBatchRange")
      .withArgs(1, 10, 9);
    await expect(anchor(f, { first: 1, last: 10_001 }))
      .to.be.revertedWithCustomError(f.aa, "InvalidBatchRange")
      .withArgs(1, 10_001, 10_001);
    await anchor(f, { first: 1, last: 10_000 }); // MAX_BATCH_EVENTS is inclusive
    expect(await f.aa.MAX_BATCH_EVENTS()).to.equal(10_000n);
  });

  it("TEST-CONTRACT-058 recordInstallation: idempotency key, nonce, sender binding", async () => {
    const f = await loadFixture(enrolled);
    const rk = releaseKeyOf(SW1, 1);
    const nonce = sha("install-nonce-1");
    const expectedId = installationIdOf(DEV1, rk, nonce);
    expect(await f.aa.computeInstallationId(DEV1, rk, nonce)).to.equal(expectedId);
    expect(await f.aa.connect(f.agent1).recordInstallation.staticCall(DEV1, rk, Code.TRUSTED, nonce)).to.equal(
      expectedId,
    );
    await expect(f.aa.connect(f.agent1).recordInstallation(DEV1, rk, Code.TRUSTED, nonce))
      .to.emit(f.aa, "InstallationRecorded")
      .withArgs(expectedId, DEV1, rk, Code.TRUSTED, nonce, 1);
    const inst = await f.aa.getInstallation(expectedId);
    expect(inst.exists).to.equal(true);
    expect(inst.deviceId).to.equal(DEV1);
    expect(inst.epoch).to.equal(1n);
    expect(inst.releaseKey).to.equal(rk);
    expect(inst.code).to.equal(Code.TRUSTED);
    expect(inst.installNonce).to.equal(nonce);
    expect(inst.recordedAt).to.equal(await time.latest());
    await expect(f.aa.connect(f.agent1).recordInstallation(DEV1, rk, Code.TRUSTED, nonce))
      .to.be.revertedWithCustomError(f.aa, "InstallationAlreadyRecorded")
      .withArgs(expectedId);
    // refused attempts are recorded with their code under a new nonce
    await f.aa.connect(f.agent1).recordInstallation(DEV1, rk, Code.HASH_MISMATCH, sha("install-nonce-2"));
    await expect(f.aa.connect(f.agent1).recordInstallation(DEV1, rk, Code.TRUSTED, ZERO32)).to.be.revertedWithCustomError(
      f.aa,
      "InvalidInstallNonce",
    );
    await expect(f.aa.connect(f.agent1).recordInstallation(DEV1, ZERO32, Code.TRUSTED, nonce))
      .to.be.revertedWithCustomError(f.aa, "InvalidField")
      .withArgs("releaseKey");
    await expect(f.aa.connect(f.agent2).recordInstallation(DEV1, rk, Code.TRUSTED, sha("n3")))
      .to.be.revertedWithCustomError(f.aa, "SenderNotDeviceAgent")
      .withArgs(f.agent2.address, DEV1);
    await expect(f.aa.connect(f.other).recordInstallation(DEV1, rk, Code.TRUSTED, sha("n4")))
      .to.be.revertedWithCustomError(f.aa, "AccessControlUnauthorizedAccount")
      .withArgs(f.other.address, AGENT_ROLE);
  });
});
