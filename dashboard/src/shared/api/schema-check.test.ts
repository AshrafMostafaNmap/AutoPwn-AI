import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";

const ROOT = resolve(import.meta.dirname, "../../..");
const CHECK_SCRIPT = join(ROOT, "scripts", "check-schema.mjs");
const COMMITTED = join(ROOT, "src", "shared", "api", "schema.d.ts");

describe("schema:check drift detector (F17)", () => {
  it("passes on committed schema.d.ts and exits non-zero when schema.d.ts drifts", () => {
    const ok = execFileSync(process.execPath, [CHECK_SCRIPT], { cwd: ROOT, encoding: "utf-8" });
    expect(ok).toMatch(/OK: schema\.d\.ts matches openapi\.json/i);

    const dir = mkdtempSync(join(tmpdir(), "autopwn-drift-test-"));
    const drifted = join(dir, "schema.d.ts");
    try {
      writeFileSync(drifted, `${readFileSync(COMMITTED, "utf-8")}\n// drift\n`, "utf-8");
      let failed = false;
      try {
        execFileSync(process.execPath, [CHECK_SCRIPT], {
          cwd: ROOT,
          env: { ...process.env, AUTOPWN_SCHEMA_PATH: drifted },
          stdio: "pipe",
        });
      } catch (err) {
        failed = true;
        expect(String((err as { stderr?: Buffer }).stderr ?? "")).toMatch(/out of sync/i);
      }
      expect(failed).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
