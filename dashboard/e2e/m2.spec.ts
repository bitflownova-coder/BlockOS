// TEST-E2E-001 (register publisher via SCR-03), TEST-E2E-005 (approval queue + approve flow),
// TEST-E2E-031 (initial: chain-offline banner and disabled chain actions).
import { expect, test } from "@playwright/test";
import { login, randomAddress, state } from "./helpers";

test("TEST-E2E-001 security admin registers a publisher; confirmed only after the relayer confirms", async ({
  page,
}) => {
  const id = `PUB-U${Math.random().toString(36).slice(2, 7).toUpperCase()}`;
  await login(page, "secadmin");
  await page.getByRole("link", { name: "Publishers", exact: true }).click();
  await page.getByRole("button", { name: "+ Register publisher" }).click();
  await page.locator("input[name=publisherId]").fill(id);
  await page.locator("input[name=name]").fill("UI Registered Ltd");
  await page.locator("input[name=initialKey]").fill(randomAddress());
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByText("PublisherRegistry.registerPublisher(")).toBeVisible();
  await page.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByTestId("chain-action-confirmed")).toBeVisible({ timeout: 45_000 });
  await expect(page.getByTestId("chain-action-confirmed")).toContainText("indexed");
  await page.getByRole("button", { name: "Close" }).last().click();
  const row = page.getByTestId("publishers-table").getByRole("row", { name: new RegExp(id) });
  await expect(row).toBeVisible();
  await expect(row.locator("[data-status=ACTIVE]")).toBeVisible();
  await expect(page.getByTestId("publisher-history")).toContainText("PublisherRegistered");
});

test("TEST-E2E-005 approval queue shows fresh dimensions and approves a release", async ({ page }) => {
  const s = state();
  await login(page, "secadmin");
  await page.getByRole("link", { name: "Approvals", exact: true }).click();
  const card = page.getByTestId(`pending-${s.releaseKey}`);
  await expect(card).toBeVisible();
  const strip = card.getByTestId("dimension-strip");
  await expect(strip.locator("[data-status=VALID]")).toBeVisible();
  await expect(strip.locator("[data-status=ACTIVE]")).toHaveCount(2);
  await expect(strip.locator("[data-status=PENDING]")).toBeVisible();
  await card.getByRole("button", { name: "Approve ✓" }).click();
  await expect(page.getByText(`SoftwareRegistry.approveRelease(${s.releaseKey})`)).toBeVisible();
  await page.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByTestId("chain-action-confirmed")).toBeVisible({ timeout: 45_000 });
  await page.getByRole("button", { name: "Close" }).last().click();
  await expect(page.getByTestId(`pending-${s.releaseKey}`)).toHaveCount(0);
});

test("TEST-E2E-031 (initial) chain offline shows the banner and disables chain actions", async ({ page }) => {
  await page.route("**/api/v1/chain/status", (route) =>
    route.fulfill({
      json: {
        chainId: 31337,
        latestBlock: null,
        indexedBlock: 10,
        status: "OFFLINE",
        contracts: {},
        relayerAddress: null,
        relayerBalanceWei: null,
        custodyDeviceStatus: null,
        indexerHalted: null,
      },
    }),
  );
  await login(page, "secadmin");
  await expect(page.getByTestId("chain-offline-banner")).toBeVisible();
  await page.getByRole("link", { name: "Publishers", exact: true }).click();
  await expect(page.getByRole("button", { name: "+ Register publisher" })).toBeDisabled();
});

test("forbidden screens show 403 instead of redirect loops", async ({ page }) => {
  await login(page, "investigator");
  await expect(page.getByRole("link", { name: "Approvals", exact: true })).toHaveCount(0);
  await page.goto("/approvals");
  await expect(page.getByTestId("forbidden")).toBeVisible();
});
