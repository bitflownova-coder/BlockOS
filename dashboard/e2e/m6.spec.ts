// M6 screens. Data is real: e2e_setup enrols the E2E device and anchors six events through the agent pipeline.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import { login, state } from "./helpers";

test("TEST-E2E-010 investigation workflow: create, verify, finding, conclude, export, download", async ({
  page,
}) => {
  test.setTimeout(120_000);
  const s = state();
  await login(page, "investigator");
  await page.getByRole("link", { name: "Investigations", exact: true }).click();
  await page.getByRole("button", { name: "New investigation" }).click();
  await page.locator("input[name=title]").fill(`E2E case ${s.deviceId}`);
  await page.locator("select[name=deviceId]").selectOption(s.deviceId);
  await page.getByRole("button", { name: "Create" }).click();
  const ws = page.getByTestId("investigation-workspace");
  await expect(ws).toBeVisible();
  await expect(ws.locator("[data-status=DRAFT]").first()).toBeVisible();
  // verify evidence: the case moves to IN_PROGRESS and the integrity view shows the anchored batch VERIFIED
  await page.getByRole("button", { name: "Verify evidence ▶" }).click();
  const integrity = page.getByTestId("forensic-integrity");
  await expect(integrity.locator("[data-batch][data-status=VERIFIED]")).toBeVisible({ timeout: 30_000 });
  await expect(page.getByTestId("sequence-strip").locator("[data-status=VERIFIED]")).toHaveCount(
    s.evidenceSeq,
  );
  await expect(ws.locator("[data-status=IN_PROGRESS]").first()).toBeVisible();
  await expect(page.getByTestId("stepper").locator("[data-step='5']")).toContainText("✓");
  // the proof dialog verifies an event against the on-chain root
  await page.getByTestId("event-status-table").getByRole("button", { name: "proof" }).first().click();
  await expect(page.getByTestId("proof-result")).toContainText("✓");
  await page.getByRole("button", { name: /close/i }).last().click();
  // finding, conclude
  await page.getByRole("button", { name: "+ Add finding" }).click();
  await page.locator("input[name=findingTitle]").fill("Evidence intact");
  await page.locator("textarea[name=findingBody]").fill("All anchored events verify against the chain.");
  await page.getByRole("button", { name: "Save finding" }).click();
  await expect(page.getByTestId("findings")).toContainText("Evidence intact");
  await page.getByRole("button", { name: "Conclude…" }).click();
  await page.locator("textarea[name=text]").fill("No tampering found.");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(ws.locator("[data-status=CONCLUDED]").first()).toBeVisible();
  // export, then download and verify the HTML against its recorded hash
  await page.getByRole("button", { name: "Export evidence report" }).click();
  const report = page.getByTestId("reports").locator("[data-version='1']");
  await expect(report).toBeVisible({ timeout: 60_000 });
  await expect(ws.locator("[data-status=EXPORTED]").first()).toBeVisible();
  const [file] = await Promise.all([
    page.waitForEvent("download"),
    report.getByRole("button", { name: "HTML" }).click(),
  ]);
  expect(file.suggestedFilename()).toMatch(/^CASE-\d{4}-\d{4}-v1\.html$/);
  const path = await file.path();
  const hash = "0x" + createHash("sha256").update(readFileSync(path)).digest("hex");
  await expect(page.getByTestId("custody-trail")).toContainText("INVESTIGATION_CREATED");
  // SCR-19: the archive lists the report; "Verify file" hashes the downloaded copy in the browser
  await page.getByRole("link", { name: "Reports", exact: true }).click();
  const row = page
    .getByTestId("reports-table")
    .locator("tr", { hasText: file.suggestedFilename().slice(0, 14) })
    .first();
  await expect(row).toBeVisible();
  await row.locator("input[type=file]").setInputFiles(path);
  await expect(row.getByTestId("verify-file-result")).toContainText("✓");
  expect(hash).toMatch(/^0x[0-9a-f]{64}$/);
});

test("SCR-15 audit timeline shows the anchored events of the E2E device", async ({ page }) => {
  const s = state();
  await login(page, "investigator");
  await page.goto(`/audit?deviceId=${s.deviceId}`);
  const timeline = page.getByTestId("timeline");
  await expect(timeline.locator("li[data-type=FILE_CREATED]")).toHaveCount(s.evidenceSeq);
  await expect(timeline.getByTestId("anchor-chip").first()).toContainText("⚓");
  await timeline.locator("li").first().getByRole("button").first().click();
  await timeline.getByRole("button", { name: "verify this event" }).first().click();
  await expect(timeline.getByTestId("verify-result").first()).toContainText("✓ verifies");
});

test("TEST-E2E-023 explorer block strip and tx decoding", async ({ page }) => {
  await login(page, "secadmin");
  await page.getByRole("link", { name: "Explorer", exact: true }).click();
  const strip = page.getByTestId("block-strip");
  await expect(strip.locator("[data-block]")).toHaveCount(10);
  await strip.locator("[data-block]").first().click();
  const detail = page.getByTestId("block-detail");
  await expect(detail).toBeVisible();
  // find a block with a BlockOS tx and open it
  await page.goto("/explorer");
  const withTx = strip.locator("[data-block]", { hasText: "BlockOS" }).first();
  await withTx.click();
  await detail.locator("[data-tx] a").first().click();
  await expect(page.getByTestId("decoded-call")).toBeVisible();
  await expect(page.getByTestId("tx-detail")).toContainText("status ✓ success");
});

test("SCR-16 the system administrator sees the users table", async ({ page }) => {
  await login(page, "sysadmin");
  await page.getByRole("link", { name: "Users", exact: true }).click();
  await expect(page.getByTestId("users-table").locator("[data-user=investigator]")).toBeVisible();
});
