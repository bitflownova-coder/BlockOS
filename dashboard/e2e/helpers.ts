import { readFileSync } from "node:fs";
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

export async function login(page: Page, username: keyof typeof USERS): Promise<void> {
  await page.goto("/login");
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(USERS[username]);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Security Center" })).toBeVisible();
}

export function randomAddress(): string {
  let hex = "";
  for (let i = 0; i < 40; i++) hex += Math.floor(Math.random() * 16).toString(16);
  return `0x${hex}`;
}
