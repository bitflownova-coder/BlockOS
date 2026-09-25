// TEST-E2E-006 (verifications log detail: checks[], dimensions, user message) + SCR-10 / SCR-11 smoke.
// Data is real: e2e_setup enrols a device via the API and ingests a genuine NOT_APPROVED evaluate() result.
import { expect, test } from "@playwright/test";
import { forget, login, state } from "./helpers";

test("TEST-E2E-006 verifications log detail shows checks, dimensions and the user message", async ({
  page,
}) => {
  const s = state();
  await login(page, "secadmin");
  await page.getByRole("link", { name: "Verifications", exact: true }).click();
  const row = page.getByTestId(`verification-${s.resultId}`);
  await expect(row).toBeVisible();
  await expect(row.locator("[data-status=NOT_APPROVED]")).toBeVisible();
  await expect(row.locator("[data-status=HELD]")).toBeVisible();
  await row.click();
  const detail = page.getByTestId("verification-detail");
  await expect(detail.getByTestId("user-message")).toHaveText(
    "Release is registered but not yet approved. Held until approval.",
  );
  const strip = detail.getByTestId("dimension-strip");
  await expect(strip.locator("[data-status=VALID]")).toBeVisible();
  await expect(strip.locator("[data-status=PENDING]")).toBeVisible();
  const checks = detail.getByTestId("checks");
  await expect(checks.locator("li")).toHaveCount(7);
  await expect(
    checks.locator("li", { hasText: "release_status" }).locator("[data-status=FAIL]"),
  ).toBeVisible();
  await expect(checks.locator("li", { hasText: "authenticity" }).locator("[data-status=PASS]")).toBeVisible();
});

test("SCR-11 shows the ALR-08 raised by the held installer and lets the security admin acknowledge it", async ({
  page,
}) => {
  const s = state();
  await login(page, "secadmin");
  await page.getByRole("link", { name: "Alerts", exact: true }).click();
  const alert = page
    .getByTestId("alerts-list")
    .locator("button", { hasText: `e2e-` })
    .filter({ hasText: s.deviceId });
  await expect(alert.first()).toBeVisible();
  await alert.first().click();
  const detail = page.getByTestId("alert-detail");
  await expect(detail).toContainText("Release is registered but not yet approved");
  await detail.getByRole("button", { name: "Acknowledge" }).click();
  await expect(detail.locator("[data-status=ACKNOWLEDGED]")).toBeVisible();
});

test("SCR-10 lists the enrolled device for the system administrator only", async ({ page }) => {
  const s = state();
  await login(page, "sysadmin");
  await page.getByRole("link", { name: "Device Enrolment", exact: true }).click();
  await page.getByLabel("Status filter").selectOption("APPROVED");
  const row = page.getByTestId(`enrolment-${s.deviceId}`);
  await expect(row).toBeVisible();
  await expect(row.locator("[data-status=APPROVED]")).toBeVisible();
  await page.goto("/");
  await page.getByRole("button", { name: /log ?out|sign out/i }).click();
  forget("sysadmin"); // signing out revoked that token
  await login(page, "secadmin");
  await expect(page.getByRole("link", { name: "Device Enrolment", exact: true })).toHaveCount(0);
});
