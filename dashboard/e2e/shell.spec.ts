import { expect, test } from "@playwright/test";

test("dashboard shell is served and unauthenticated users land on login", async ({ page }) => {
  await page.goto("/");
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
});
