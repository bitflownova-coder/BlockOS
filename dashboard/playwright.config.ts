import { defineConfig } from "@playwright/test";

// docs/19 §6: retries are disabled; flaky tests must be investigated, not re-run.
export default defineConfig({
  testDir: "./e2e",
  retries: 0,
  use: { baseURL: "http://127.0.0.1:5173", browserName: "chromium" },
  webServer: {
    command: "npm run dev",
    url: "http://127.0.0.1:5173",
    reuseExistingServer: true,
    timeout: 60_000,
  },
});
