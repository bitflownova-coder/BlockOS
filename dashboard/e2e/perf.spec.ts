// TEST-PERF-004 (NFR-004 alert propagation) and TEST-PERF-005 (NFR-007 list render with 10 000 rows), docs/19 §3.10.
// The device side runs in scripts/e2e_perf.py; both ends use this machine's wall clock. The tests assert that the
// measurement happened correctly; whether a TARGET is met is decided by evaluation/analysis from the recorded values.
// With BLOCKOS_PERF_OUT set, the raw values are written there (evaluation/results/<run>/perf/) for the analysis.
import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";
import { login } from "./helpers";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "../..");
const python = resolve(root, ".venv/Scripts/python.exe");
const helper = resolve(root, "scripts/e2e_perf.py");
const RUNS = 10;

function record(name: string, header: string, rows: string[]): void {
  const dir = process.env.BLOCKOS_PERF_OUT ?? resolve(here, "../test-results/perf");
  mkdirSync(dir, { recursive: true });
  writeFileSync(resolve(dir, `${name}.csv`), [header, ...rows].join("\n") + "\n");
}

test("TEST-PERF-004 alert propagation: ingest -> alert visible in the dashboard", async ({ page }) => {
  test.setTimeout(240_000);
  const child = spawn(python, [helper, "alert"], { cwd: root, stdio: ["pipe", "pipe", "inherit"] });
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const next = async (): Promise<Record<string, unknown>> =>
    JSON.parse((await lines.next()).value as string) as Record<string, unknown>;
  try {
    expect((await next()).ready).toBe(true);
    await login(page, "secadmin");
    await page.getByRole("link", { name: "Alerts", exact: true }).click();
    await expect(page.getByTestId("alerts-list")).toBeVisible();
    const rows: string[] = [];
    for (let i = 0; i < RUNS; i++) {
      child.stdin.write("GO\n");
      const sent = await next();
      await expect(page.getByText(String(sent.path), { exact: false })).toBeVisible({ timeout: 15_000 });
      const latency = Date.now() - Number(sent.sentMs);
      rows.push(`${i},${latency.toFixed(1)}`);
    }
    record("perf_004", "run,latency_ms", rows);
    expect(rows).toHaveLength(RUNS);
  } finally {
    child.stdin.end();
    child.kill();
  }
});

test("TEST-PERF-005 audit timeline with 10 000 events renders its first server-side page", async ({
  page,
}) => {
  test.setTimeout(600_000);
  const seeded = JSON.parse(
    execFileSync(python, [helper, "seed-events", "10000"], { cwd: root, encoding: "utf-8", timeout: 480_000 })
      .trim()
      .split(/\r?\n/)
      .pop() ?? "{}",
  ) as { deviceId: string; events: number };
  expect(seeded.events).toBe(10_000);
  await login(page, "investigator");
  const rows: string[] = [];
  for (let i = 0; i < RUNS; i++) {
    const started = Date.now();
    await page.goto(`/audit?deviceId=${seeded.deviceId}`);
    const timeline = page.getByTestId("timeline");
    await expect(timeline.locator("li").first()).toBeVisible({ timeout: 20_000 });
    const renderMs = Date.now() - started;
    // server-side pagination: one page (200) of the 10 000 events is rendered, not all of them
    const shown = await timeline.locator(":scope > li").count();
    expect(shown).toBeGreaterThan(0);
    expect(shown).toBeLessThanOrEqual(200);
    rows.push(`${i},${renderMs},${shown}`);
  }
  record("perf_005", "run,render_ms,rows_rendered", rows);
});
