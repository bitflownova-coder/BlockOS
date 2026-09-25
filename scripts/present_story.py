"""The presentation story (docs/11): scene narration and background information, shared by the terminal presenter
(present.py) and the web presenter (present_server.py). Narration only: every step that runs is certify_demo's own
step (scripts/_demo_steps*.py); nothing here defines demo behaviour, verdicts or data.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

DASHBOARD = "http://127.0.0.1:5173"
Row = tuple[str, str, str]


@dataclass(frozen=True)
class Scene:
    demo: str  # certify_demo key: the source of the step that runs
    title: str
    say: str  # what is about to happen, in plain words
    why: str  # why it matters (the claim it supports)
    watch: str  # what to point at afterwards
    screen: str  # dashboard path to open
    login_as: str = "secadmin"
    under_the_hood: list[str] = field(default_factory=list)  # contract functions, API, agent, screens
    talking_points: list[str] = field(default_factory=list)
    minutes: int = 2


SCENES: dict[str, list[Scene]] = {
    "1": [
        Scene(
            "1",
            "A publisher becomes trusted",
            "A security administrator registers the software company NovaSoft (PUB-001) on the blockchain, together "
            "with its signing key KEY-A.",
            "Trust has to start somewhere. In BlockOS it starts with an on-chain identity that only a security "
            "administrator can create; a company cannot declare itself trustworthy.",
            "Publishers: PUB-001 is ACTIVE with KEY-A ACTIVE, and its history comes straight from chain events. The "
            "Explorer shows the decoded registerPublisher transaction.",
            "/publishers",
            under_the_hood=[
                "Contract: PublisherRegistry.registerPublisher (SECURITY_ADMIN_ROLE only)",
                "Backend relayer submits the transaction; the 4-part completion rule (receipt, event, fresh "
                "chain read, indexed) decides CONFIRMED",
                "Screens: SCR-03 Publishers, SCR-18 Explorer, SCR-06 Trust Graph",
            ],
            talking_points=[
                "Publishers cannot self-register (FR-006).",
                "The record is append-only and visible in the explorer.",
                "Database for operations, blockchain for trust.",
            ],
        ),
    ],
    "2A": [
        Scene(
            "2A",
            "The publisher signs and submits a release",
            "NovaSoft hashes its installer NovaEditor 1.0.0, signs the release with its OWN key through the "
            "publisher CLI, and submits it to the chain.",
            "The smart contract itself checks the signature (ecrecover) and refuses anything not signed by an "
            "active key of an active publisher. The installer bytes never go on chain: only a 32-byte hash.",
            "Approvals: the release is PENDING. It is signed and authentic, but nobody has approved it yet.",
            "/approvals",
            minutes=3,
            under_the_hood=[
                "CLI: blockos-publish register / hash / sign / release (EIP-191 signature)",
                "Contract: SoftwareRegistry.registerSoftware, registerRelease (ecrecover inside)",
                "releaseKey = keccak256(softwareId, releaseSequence)",
            ],
            talking_points=[
                "Signed is not the same as approved.",
                "The publisher's key never leaves the publisher; the backend never signs releases.",
            ],
        ),
        Scene(
            "2A",
            "Security approves the release",
            "The security administrator approves NovaEditor 1.0.0 on chain.",
            "Approval is a separate trust dimension. The verdict for the same file now changes, because it is read "
            "live from the chain, never from a cached database copy.",
            "Verifications: the verdict moves from NOT_APPROVED to TRUSTED, with all three trust dimensions shown.",
            "/verifications",
            under_the_hood=[
                "Contract: SoftwareRegistry.approveRelease",
                "API: POST /api/v1/verify reads the chain directly",
            ],
            talking_points=[
                "Three trust dimensions: authenticity, current trust (publisher and key), release approval."
            ],
        ),
    ],
    "2B": [
        Scene(
            "2B",
            "The gatekeeper holds an unapproved installer",
            "The installer is downloaded on the lab PC LAB-PC-01. The BlockOS agent moves it into staging and asks the "
            "chain whether it may be installed.",
            "The endpoint does not trust a file just because it is signed. While the release is only PENDING, the "
            "file is held and the user cannot install it.",
            "Verifications: the agent's verdict NOT_APPROVED, installer state HELD.",
            "/verifications",
            minutes=2,
            under_the_hood=[
                "Agent: Downloads watcher -> staging -> blockos_core.verification.evaluate() against the chain",
                "Upload: POST /api/v1/ingest/verification-results (device-signed)",
            ],
            talking_points=[
                "Gatekeeping, not kernel interception: installation happens only through `blockos install`."
            ],
        ),
        Scene(
            "2B",
            "After approval: verify, install, record on chain",
            "Now that 1.0.0 is approved, the agent re-verifies the held file and `blockos install` runs it. The "
            "installation is recorded on the chain with the device's own key.",
            "The chain of trust now reaches the endpoint: publisher -> key -> software -> release -> installation.",
            "Trust Graph: PUB-001 -> KEY-A -> NovaEditor 1.0.0 (APPROVED) -> LAB-PC-01. Click the release node.",
            "/trust-graph",
            under_the_hood=[
                "Agent: re-verification, `blockos install`, AuditAnchor.recordInstallation (device key)",
                "Indexer: InstallationRecorded -> installations read model",
            ],
        ),
    ],
    "3": [
        Scene(
            "3",
            "A tampered installer",
            "An attacker changes one byte of the genuine installer and ships it with the original, genuinely signed "
            "manifest.",
            "Modification is detected: the file's hash no longer matches the hash registered on chain. A database-only "
            "system could be fooled if the attacker also edited the stored hash; here the reference lives on chain.",
            "Alerts: a CRITICAL 'tampered installer' alert with the expected and actual hashes; the file is quarantined "
            "and installation is refused.",
            "/alerts",
            under_the_hood=[
                "Verdict HASH_MISMATCH (BLK-VERIFY-002) -> QUARANTINED, ALR-01",
                "Variant: an edited manifest gives BAD_SIGNATURE (ALR-02)",
            ],
        ),
    ],
    "4": [
        Scene(
            "4",
            "A fake update from an unauthorised publisher",
            "'ShadowWare' ships a fake 'critical NovaEditor 1.2.0 update', then tries to register it on the chain with "
            "its own key.",
            "Fake updates are recognised on the endpoint, and the chain itself refuses the unauthorised publisher.",
            "Explorer: the reverted transactions with their decoded errors (NotActivePublisherKey, "
            "AccessControlUnauthorizedAccount). Alerts: UNKNOWN_RELEASE.",
            "/explorer",
            under_the_hood=[
                "Verdict UNKNOWN_RELEASE -> QUARANTINED, ALR-03",
                "Contract reverts decoded to BLK-CHAIN-122 and BLK-AUTH-006",
            ],
            talking_points=[
                "BlockOS does not stop phishing in general; it stops users trusting fake software updates."
            ],
        ),
    ],
    "5": [
        Scene(
            "5",
            "A genuine update, then a rollback attack",
            "NovaSoft releases 1.1.0 as release #2, linked to #1, and security approves it. Then someone tries to put the "
            "OLD version 1.0.0 back.",
            "Genuine updates verify; rollbacks to older, possibly vulnerable versions are blocked. Ordering comes from "
            "the on-chain release sequence, never from version strings.",
            "Provenance: #1 -> #2 with their registration and approval transactions. The old version was a DOWNGRADE and "
            "was quarantined.",
            "/software/SW-001/provenance",
            minutes=3,
            under_the_hood=[
                "Contract: registerRelease with previousReleaseKey, approveRelease",
                "Verdict DOWNGRADE (installed #2 > candidate #1) -> QUARANTINED, ALR-07",
            ],
        ),
    ],
    "6": [
        Scene(
            "6",
            "Revocation: a valid signature that is no longer trusted",
            "KEY-A is reported compromised. Security adds a replacement KEY-B and revokes KEY-A; the release is re-signed "
            "with KEY-B and approved again. Then a vulnerable release is revoked, and the publisher is suspended and "
            "reinstated.",
            "A signature can be mathematically valid and still untrusted. BlockOS separates 'who signed it' from 'do we "
            "still trust that signer', and the chain keeps the key's entire history.",
            "Trust Graph: KEY-A struck through as REVOKED. Verdicts moved KEY_REVOKED -> NOT_APPROVED (re-signed) -> "
            "TRUSTED, then RELEASE_REVOKED and PUBLISHER_SUSPENDED.",
            "/trust-graph",
            minutes=5,
            under_the_hood=[
                "Contract: addKey, revokeKey, reSignRelease, approveRelease, revokeRelease, suspendPublisher, "
                "reinstatePublisher",
                "Backend re-evaluation raises ALR-10 for installed software and auto-resolves it on recovery",
            ],
            talking_points=[
                "Strict v1 policy: a revoked key makes every release it signed untrusted until re-signed.",
                "Nobody can later claim 'KEY-A was never compromised'.",
            ],
        ),
    ],
    "7A": [
        Scene(
            "7A",
            "Audit evidence is anchored, then a DBA tampers with it",
            "The agent records file activity as a hash chain, seals batches into Merkle roots and anchors each root on "
            "the chain with the device's key. Then a malicious database administrator edits one stored event.",
            "Anchored evidence cannot be changed without detection, even by someone with full database access.",
            "Audit timeline: the edited event. The forensic run reports the batch TAMPERED: the on-chain root no longer "
            "matches, localised to the exact event.",
            "/audit",
            login_as="investigator",
            minutes=4,
            under_the_hood=[
                "Agent: hash chain h_i = SHA256(h_i-1 || event), Merkle root per batch, AuditAnchor.anchorAuditBatch",
                "scripts/demo_tamper.py plays the malicious DBA (only possible in dev/demo/eval databases)",
                "Forensics: blockos_core.forensics.verify_window against the on-chain anchors",
            ],
        ),
    ],
    "7B": [
        Scene(
            "7B",
            "The investigation and the evidence report",
            "A forensic investigator opens a case, verifies the evidence, records a finding, concludes the case and "
            "exports a report.",
            "Every investigator action is itself hash-chained and anchored (chain of custody), and the report carries its "
            "own SHA-256, so the report can be checked later too.",
            "Investigations and Reports: the TAMPERED finding, the custody trail anchored on CUSTODY-LOG, the report "
            "hash that re-verifies on download.",
            "/investigations",
            login_as="investigator",
            minutes=3,
            under_the_hood=[
                "API: investigations, forensic runs, findings, conclude, export (API-FOR-*, API-RPT-*)",
                "CUSTODY-LOG: a virtual device with its own key anchoring every custody action",
            ],
        ),
    ],
}

OVERVIEW: dict[str, Any] = {
    "thesis": "BlockOS establishes a blockchain-backed chain of trust from publisher -> signing key -> software -> "
    "release -> update -> endpoint installation -> subsequent forensic audit evidence.",
    "idea": "Database for operations, blockchain for trust. Every trust decision is read directly from the chain; "
    "PostgreSQL only keeps fast copies for the dashboard.",
    "components": [
        [
            "Smart contracts",
            "PublisherRegistry, SoftwareRegistry and AuditAnchor on a local Hardhat chain (31337). "
            "They hold publishers, keys, releases, approvals, installations and audit anchors.",
        ],
        ["Publisher CLI", "blockos-publish: the publisher signs and submits releases with its own key."],
        [
            "Backend",
            "FastAPI: API for the dashboard, relayer for security-admin actions, indexer building read models "
            "from chain events, alert rules, forensics and reports.",
        ],
        [
            "Agent",
            "On each Windows endpoint: watches downloads (gatekeeper), records audit events as a hash chain, "
            "anchors Merkle roots with its own device key.",
        ],
        [
            "Dashboard",
            "React: Security Center, publishers, approvals, trust graph, provenance, alerts, verifications, "
            "devices, investigations, forensic integrity, explorer.",
        ],
    ],
    "dimensions": [
        ["Cryptographic authenticity", "Did the claimed key really sign this release?"],
        ["Current trust", "Are the publisher and its signing key still trusted right now?"],
        ["Release approval", "Has security approved this exact release, and not revoked it?"],
    ],
    "glossary": [
        ["releaseKey", "keccak256(softwareId, releaseSequence): the one identifier of a release everywhere."],
        ["releaseSequence", "Strictly increasing release number; drives ordering and downgrade decisions."],
        ["fileHash", "SHA-256 of the installer. The only part of the file that goes on chain."],
        [
            "Verdict",
            "TRUSTED, NOT_APPROVED, HASH_MISMATCH, BAD_SIGNATURE, UNKNOWN_RELEASE, KEY_REVOKED, "
            "PUBLISHER_SUSPENDED, PUBLISHER_REVOKED, RELEASE_REVOKED, DOWNGRADE.",
        ],
        [
            "Gatekeeper",
            "The agent stages, verifies, holds or quarantines installers; not kernel enforcement.",
        ],
        [
            "Hash chain",
            "Each audit event's hash includes the previous one, so deleting or reordering breaks it.",
        ],
        [
            "Merkle root / anchor",
            "One 32-byte root per batch of events, written on chain with the device key.",
        ],
        ["CUSTODY-LOG", "The backend's own anchored log of every investigator and admin action."],
    ],
    "limits": "Single-node Hardhat chain (not a production network); gatekeeping, not kernel enforcement; the chain "
    "cannot attest to events that were never captured.",
}


def story(start: str) -> list[tuple[Scene, Callable[..., list[Row]], bool]]:
    """certify_demo's plan (the certified steps, in story order) with the scene that narrates each step."""
    from certify_demo import DEMOS, plan

    keys = list(DEMOS)
    used: dict[str, int] = {}
    out = []
    for key, fn, needs_agent in plan(keys[keys.index(start) :]):
        scenes = SCENES[key]
        i = used.get(key, 0)
        used[key] = i + 1
        out.append((scenes[min(i, len(scenes) - 1)], fn, needs_agent))
    return out


def scene_json(scene: Scene) -> dict[str, Any]:
    return {**asdict(scene), "url": DASHBOARD + scene.screen}
