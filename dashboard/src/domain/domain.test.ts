import { describe, expect, it } from "vitest";
import { badgeFor } from "./badges";
import { getAddress, keccak256Hex } from "./eip55";
import { shortHash } from "./format";
import { screenAllowed } from "./permissions";

describe("domain", () => {
  it("keccak256 matches the known empty-string digest", () => {
    expect(keccak256Hex(new Uint8Array())).toBe(
      "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
    );
  });

  it("EIP-55 checksum matches the Hardhat relayer address", () => {
    expect(getAddress("0x70997970c51812dc3a010c7d01b50e0d17dc79c8")).toBe(
      "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    );
  });

  it("every verdict badge carries an icon and a label", () => {
    for (const v of ["TRUSTED", "NOT_APPROVED", "HASH_MISMATCH", "VERIFICATION_UNAVAILABLE"]) {
      const b = badgeFor(v);
      expect(b.icon.length).toBeGreaterThan(0);
      expect(b.label.length).toBeGreaterThan(0);
    }
    expect(badgeFor(null).label).toBe("UNAVAILABLE");
  });

  it("truncates hashes and mirrors screen permissions", () => {
    expect(shortHash("0x" + "ab".repeat(32))).toBe("0xabab…abab");
    expect(screenAllowed("/approvals", "FORENSIC_INVESTIGATOR")).toBe(false);
    expect(screenAllowed("/approvals", "SECURITY_ADMINISTRATOR")).toBe(true);
  });
});
