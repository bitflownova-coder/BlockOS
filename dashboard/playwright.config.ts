import { defineConfig } from "@playwright/test";

// docs/19 section 6: retries are disabled; flaky tests must be investigated, not re-run.
// The backend and dashboard are started (or reused) automatically; the chain and database come from
// scripts/bootstrap_dev. e2e/global-setup.ts prepares unique test data on the dev stack.
export default defineConfig({
  testDir: "./e2e",
  retries: 0,
  workers: 1,
  timeout: 60_000,
  globalSetup: "./e2e/global-setup.ts",
  use: { baseURL: "http://127.0.0.1:5173", browserName: "chromium" },
  webServer: [
    {
      command: "..\\..\\.venv\\Scripts\\python.exe -m uvicorn app.asgi:app --host 127.0.0.1 --port 8000",
      cwd: "../services/backend",
      url: "http://127.0.0.1:8000/api/v1/health",
      reuseExistingServer: true,
      timeout: 60_000,
    },
    { command: "npm run dev", url: "http://127.0.0.1:5173", reuseExistingServer: true, timeout: 60_000 },
  ],
});
