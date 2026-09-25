// SCR-09 Devices and Device Health (M5, basic). Data is real: e2e_setup enrols a device and sends one signed
// heartbeat through API-AGENT-03; the backend health monitor (15 s) derives the health status.
import { expect, test } from "@playwright/test";
import { login, state } from "./helpers";

test("SCR-09 shows heartbeat-derived health, the collector matrix and continuity", async ({ page }) => {
  const s = state();
  await login(page, "sysadmin");
  await page.getByRole("link", { name: "Devices", exact: true }).click();
  const row = page.locator(`[data-device="${s.deviceId}"]`);
  await expect(row).toBeVisible();
  // the monitor runs every 15 s; health is ONLINE (or WARNING if this spec runs > 60 s after setup), never UNKNOWN
  await expect(async () => {
    await page.reload();
    await expect(
      row.getByTestId("health").locator("[data-status=ONLINE], [data-status=WARNING]"),
    ).toBeVisible({
      timeout: 1000,
    });
  }).toPass({ timeout: 30_000 });
  await row.click();
  const detail = page.getByTestId("device-detail");
  const matrix = detail.getByTestId("collector-matrix");
  await expect(
    matrix.locator('[data-collector="process"] [data-status=DISABLED_NO_PRIVILEGE]'),
  ).toBeVisible();
  await expect(matrix.locator('[data-collector="watchdog"] [data-status=ENABLED]')).toBeVisible();
  await expect(detail.getByTestId("continuity")).toContainText("gaps: none");
  await expect(detail.getByTestId("heartbeat-strip")).toBeVisible(); // API-DEV-08: system administrator only
});

test("SCR-09 hides the heartbeat history from the forensic investigator", async ({ page }) => {
  const s = state();
  await login(page, "investigator");
  await page.goto(`/devices/${s.deviceId}`);
  await expect(page.getByTestId("device-detail")).toBeVisible();
  await expect(page.getByTestId("heartbeat-strip")).toHaveCount(0);
});

test("SCR-09 Disable device: typed confirmation, unenrollDevice confirmed on chain, lifecycle DISABLED", async ({
  page,
}) => {
  const s = state();
  await login(page, "sysadmin");
  await page.goto(`/devices/${s.disposableDeviceId}`);
  const detail = page.getByTestId("device-detail");
  await expect(detail).toBeVisible();
  await page.getByRole("button", { name: "Disable device" }).click();
  const proceed = page.getByRole("button", { name: "Continue" });
  await page.locator("input[name=confirmDeviceId]").fill("WRONG-ID");
  await page.locator("textarea[name=reason]").fill("e2e: agent reinstalled");
  await expect(proceed).toBeDisabled();
  await page.locator("input[name=confirmDeviceId]").fill(s.disposableDeviceId);
  await proceed.click();
  await page.getByRole("button", { name: "Confirm" }).click();
  await expect(page.locator("[data-status=CONFIRMED]")).toBeVisible({ timeout: 45_000 });
  await page.getByRole("button", { name: "Close", exact: true }).last().click();
  const row = page.locator(`[data-device="${s.disposableDeviceId}"]`);
  await expect(row.locator("[data-status=DISABLED]")).toBeVisible();
  await expect(page.getByRole("button", { name: "Disable device" })).toHaveCount(0);
});
