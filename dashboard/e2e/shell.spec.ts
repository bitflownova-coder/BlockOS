import { expect, test } from "@playwright/test";

test("dashboard shell is served", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByTestId("shell-status")).toBeVisible();
});
