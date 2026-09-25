// M4 smoke: SCR-03 lifecycle actions through the relayer (add key, suspend, reinstate) and the SCR-07 skeleton.
// Full provenance E2E (TEST-E2E-004) is M6.
import { expect, test, type Page } from "@playwright/test";
import { login, randomAddress, state } from "./helpers";

async function confirm(page: Page) {
  await page.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByTestId("chain-action-confirmed")).toBeVisible({ timeout: 45_000 });
  await page.getByRole("button", { name: "Close" }).last().click();
}

test("SCR-03 security admin adds a key, suspends and reinstates a publisher", async ({ page }) => {
  const s = state();
  await login(page, "secadmin");
  await page.getByRole("link", { name: "Publishers", exact: true }).click();
  await page
    .getByTestId("publishers-table")
    .getByRole("row", { name: new RegExp(s.publisherId) })
    .click();
  const actions = page.getByTestId("publisher-actions");
  await actions.getByRole("button", { name: "+ Key" }).click();
  const key = randomAddress();
  await page.locator("input[name=keyAddress]").fill(key);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByText("PublisherRegistry.addKey(")).toBeVisible();
  await confirm(page);
  await expect(page.getByText(key.slice(0, 6), { exact: false }).first()).toBeVisible();

  await actions.getByRole("button", { name: "Suspend" }).click();
  await confirm(page);
  await expect(actions.getByRole("button", { name: "Reinstate" })).toBeVisible();
  await actions.getByRole("button", { name: "Reinstate" }).click();
  await confirm(page);
  await expect(actions.getByRole("button", { name: "Suspend" })).toBeVisible();
});

test("SCR-07 provenance skeleton shows the release lane and its chain events", async ({ page }) => {
  const s = state();
  await login(page, "secadmin");
  await page.goto(`/software/${s.softwareId}/provenance`);
  const node = page.getByTestId("prov-1");
  await expect(node).toBeVisible();
  await expect(node.locator("[data-event=REGISTERED]")).toBeVisible();
});
