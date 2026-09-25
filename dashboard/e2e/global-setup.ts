// Prepares unique E2E data (scripts/e2e_setup.py) and stores it for the specs.
import { execFileSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));

export default function globalSetup(): void {
  const root = resolve(here, "../..");
  const python = resolve(root, ".venv/Scripts/python.exe");
  const out = execFileSync(python, [resolve(root, "scripts/e2e_setup.py")], { cwd: root, encoding: "utf-8" });
  const line = out.trim().split(/\r?\n/).pop() ?? "{}";
  writeFileSync(resolve(here, ".state.json"), line);
  writeFileSync(resolve(here, ".sessions.json"), "{}"); // sessions never outlive one run (the DB may be reset)
}
