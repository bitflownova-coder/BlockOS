// M6 catalogue completion (docs/19 section 3.8): TEST-E2E-002, 003, 020, 021, 022, 030, 031. Real data from e2e_setup.
import { promises as fs } from "node:fs";
import { expect, test, type Page } from "@playwright/test";
import { login, state } from "./helpers";

async function token(page: Page): Promise<string> {
  const raw = await page.evaluate(() => sessionStorage.getItem("blockos.session"));
  return (JSON.parse(raw ?? "{}") as { token: string }).token;
}

async function chainAction(page: Page, path: string, body: unknown = {}): Promise<void> {
  const t = await token(page);
  const headers = { Authorization: `Bearer ${t}`, "Idempotency-Key": crypto.randomUUID() };
  const resp = await page.request.post(`/api/v1${path}`, { headers, data: body });
  expect(resp.status(), await resp.text()).toBe(202);
  const id = ((await resp.json()) as { id: string }).id;
  await expect
    .poll(
      async () => {
        const r = await page.request.get(`/api/v1/chain-actions/${id}`, {
          headers: { Authorization: `Bearer ${t}` },
        });
        return ((await r.json()) as { status: string }).status;
      },
      { timeout: 45_000 },
    )
    .toBe("CONFIRMED");
}

const OFFLINE = {
  chainId: 31337,
  latestBlock: null,
  indexedBlock: 10,
  status: "OFFLINE",
  contracts: {},
  relayerAddress: null,
  relayerBalanceWei: null,
  custodyDeviceStatus: null,
  indexerHalted: null,
};

test("TEST-E2E-002 publisher detail keys and history with tx links", async ({ page }) => {
  const s = state();
  await login(page, "secadmin");
  await page.getByRole("link", { name: "Publishers", exact: true }).click();
  await page
    .getByRole("row", { name: new RegExp(s.publisherId) })
    .first()
    .click();
  const history = page.getByTestId("publisher-history");
  await expect(history).toContainText("PublisherRegistered");
  await history.locator("li", { hasText: "PublisherRegistered" }).getByRole("link").first().click();
  await expect(page.getByTestId("decoded-call")).toContainText("PublisherRegistry.registerPublisher");
});

test("TEST-E2E-003 software catalogue opens release detail with fresh dimensions", async ({ page }) => {
  const s = state();
  await login(page, "secadmin");
  await page.getByRole("link", { name: "Software", exact: true }).click();
  await page.getByText(s.softwareId).first().click();
  await page.getByTestId("releases-table").getByRole("link", { name: "1.0.0" }).click();
  const detail = page.getByTestId("release-detail");
  await expect(detail).toContainText(s.softwareId);
  await expect(detail.getByTestId("dimensions")).toBeVisible();
  await expect(detail.getByTestId("lifecycle-events")).toContainText("REGISTERED");
});

test("TEST-E2E-020 trust graph renders the dataset, node detail, live pulse on change", async ({ page }) => {
  test.setTimeout(120_000);
  const s = state();
  await login(page, "secadmin");
  await page.getByRole("link", { name: "Trust Graph", exact: true }).click();
  await page.getByLabel("Publisher filter").selectOption(s.publisherId);
  const graph = page.getByTestId("trust-graph");
  const pub = graph.locator(`.react-flow__node[data-id="publisher:${s.publisherId}"]`);
  await expect(pub).toBeVisible();
  await expect(graph.locator(`.react-flow__node[data-id="release:${s.releaseKey}"]`)).toBeVisible();
  await expect(graph.locator(`.react-flow__node[data-id="key:${s.signer.toLowerCase()}"]`)).toBeVisible();
  await graph.locator(`.react-flow__node[data-id="release:${s.releaseKey}"]`).click();
  const detail = page.getByTestId("node-detail");
  await expect(detail.getByRole("link", { name: "release detail →" })).toBeVisible();
  await expect(detail.getByTestId("dimension-strip")).toBeVisible();
  // Export PNG (ADR-002): a non-empty PNG image download
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: "Export PNG" }).click(),
  ]);
  expect(download.suggestedFilename()).toMatch(/^blockos-trust-graph-.*\.png$/);
  const png = await fs.readFile(await download.path());
  expect(png.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
  expect(png.length).toBeGreaterThan(5_000);
  // a change on chain (suspend) pulses the publisher node; reinstate restores the dataset
  await chainAction(page, `/publishers/${s.publisherId}/suspend`, { note: "e2e pulse" });
  await expect(pub).toHaveClass(/animate-pulse/, { timeout: 30_000 });
  await chainAction(page, `/publishers/${s.publisherId}/reinstate`, { note: "e2e pulse" });
});

test("TEST-E2E-021 provenance timeline links events to the explorer and releases to detail", async ({
  page,
}) => {
  const s = state();
  await login(page, "investigator");
  await page.goto(`/software/${s.softwareId}/provenance`);
  const lane = page.getByTestId("provenance-lane");
  await expect(lane.getByTestId("prov-1")).toContainText("REGISTERED".toLowerCase());
  await lane.getByTestId("prov-1").getByRole("link", { name: /^tx/ }).first().click();
  await expect(page.getByTestId("tx-detail")).toBeVisible();
  await page.goto(`/software/${s.softwareId}/provenance`);
  await lane.getByTestId("prov-1").getByRole("link", { name: /#1/ }).click();
  await expect(page.getByTestId("release-detail")).toBeVisible();
});

test("TEST-E2E-022 device health list and detail (collector matrix, continuity)", async ({ page }) => {
  const s = state();
  await login(page, "sysadmin");
  await page.getByRole("link", { name: "Devices", exact: true }).click();
  await page.locator(`[data-device="${s.deviceId}"]`).click();
  const detail = page.getByTestId("device-detail");
  await expect(detail.getByTestId("collector-matrix")).toBeVisible();
  await expect(detail.getByTestId("continuity")).toContainText("last ingested");
  await expect(detail.getByTestId("heartbeat-strip")).toBeVisible();
});

for (const [width, height] of [
  [1280, 720],
  [1024, 768],
  [768, 1024],
] as const) {
  test(`TEST-E2E-030 layout at ${width}x${height} has no horizontal page overflow`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    await login(page, "secadmin");
    for (const path of ["/", "/trust-graph", "/alerts", "/investigations", "/explorer", "/devices"]) {
      await page.goto(path);
      await page.waitForLoadState("networkidle");
      const overflow = (await page.evaluate(
        "document.documentElement.scrollWidth - window.innerWidth",
      )) as number;
      expect(overflow, `${path} overflows by ${overflow}px at ${width}px`).toBeLessThanOrEqual(1);
    }
  });
}

test("TEST-E2E-031 chain offline: banner, disabled chain actions, ⧗ markers and stale watermarks", async ({
  page,
}) => {
  const s = state();
  await page.route("**/api/v1/chain/status", (route) => route.fulfill({ json: OFFLINE }));
  await login(page, "secadmin");
  await expect(page.getByTestId("chain-offline-banner")).toBeVisible();
  await page.goto(`/releases/${s.releaseKey}`);
  await expect(page.getByTestId("release-detail")).toContainText("⧗ UNAVAILABLE");
  await expect(page.getByRole("button", { name: "Approve" })).toBeDisabled();
  await page.goto("/trust-graph");
  await expect(page.getByTestId("stale")).toBeVisible();
  await page.goto(`/software/${s.softwareId}/provenance`);
  await expect(page.getByTestId("stale")).toBeVisible();
  await page.goto("/explorer");
  await expect(page.getByText("Explorer unavailable — blockchain unreachable.")).toBeVisible();
});
