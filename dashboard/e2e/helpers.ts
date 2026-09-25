import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
import { expect, type Page } from "@playwright/test";

export interface E2EState {
  publisherId: string;
  softwareId: string;
  releaseKey: string;
  signer: string;
  deviceId: string;
  resultId: string;
  stagingId: string;
  disposableDeviceId: string;
  evidenceSeq: number;
}

export function state(): E2EState {
  return JSON.parse(readFileSync(resolve(here, ".state.json"), "utf-8")) as E2EState;
}

// Demo-only credentials from demo/dataset.yaml (LOCAL-TEST-ONLY).
export const USERS = {
  secadmin: "Demo-SecAdmin-2026",
  sysadmin: "Demo-SysAdmin-2026",
  investigator: "Demo-Investigator-2026",
} as const;

const SESSION_KEY = "blockos.session"; // src/auth/AuthContext.tsx
const SESSIONS = resolve(here, ".sessions.json");

type Cache = Record<string, { value: string; expiresAt: string }>;

function readCache(): Cache {
  return existsSync(SESSIONS) ? (JSON.parse(readFileSync(SESSIONS, "utf-8")) as Cache) : {};
}

/** Drop a cached session (e.g. after the test signed out, which revokes the JWT server-side). */
export function forget(username: keyof typeof USERS): void {
  const cache = readCache();
  delete cache[username];
  writeFileSync(SESSIONS, JSON.stringify(cache));
}

/**
 * Sign in through the login form once per role, then reuse that session, as a real user does. The backend
 * rate-limits logins to 10 per minute per IP (docs/10), which the growing suite would otherwise exceed.
 */
export async function login(page: Page, username: keyof typeof USERS): Promise<void> {
  const cached = readCache()[username];
  if (cached && new Date(cached.expiresAt).getTime() - Date.now() > 5 * 60_000) {
    await page.goto("/login");
    await page.evaluate(([k, v]) => sessionStorage.setItem(k, v), [SESSION_KEY, cached.value] as const);
    await page.goto("/");
    const reused = await page
      .getByRole("heading", { name: "Security Center" })
      .waitFor({ state: "visible", timeout: 10_000 })
      .then(() => true)
      .catch(() => false);
    if (reused) return;
    await page.evaluate((k) => sessionStorage.removeItem(k), SESSION_KEY); // stale: fall back to the form
  }
  await page.goto("/login");
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(USERS[username]);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Security Center" })).toBeVisible();
  const value = await page.evaluate((k) => sessionStorage.getItem(k), SESSION_KEY);
  if (value) {
    const cache = readCache();
    cache[username] = { value, expiresAt: (JSON.parse(value) as { expiresAt: string }).expiresAt };
    writeFileSync(SESSIONS, JSON.stringify(cache));
  }
}

export function randomAddress(): string {
  let hex = "";
  for (let i = 0; i < 40; i++) hex += Math.floor(Math.random() * 16).toString(16);
  return `0x${hex}`;
}
