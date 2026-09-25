// M7 (docs/17 FAIL-15): the dashboard shows "⚠ indexer halted" while the chain itself stays reachable.
import { expect, test } from "@playwright/test";
import { login } from "./helpers";

test("TEST-FAIL-015 (UI) indexer halted: banner with the BLK code, chain still online", async ({ page }) => {
  await page.route("**/api/v1/chain/status", async (route) => {
    const real = await route.fetch();
    await route.fulfill({ response: real, json: { ...(await real.json()), indexerHalted: "BLK-CHAIN-009" } });
  });
  await login(page, "secadmin");
  const banner = page.getByTestId("indexer-halted-banner");
  await expect(banner).toBeVisible();
  await expect(banner).toContainText("⚠ indexer halted (BLK-CHAIN-009)");
  await expect(page.getByTestId("chain-offline-banner")).toHaveCount(0);
});
