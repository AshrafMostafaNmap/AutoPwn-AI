// Verify that src/shared/api/schema.d.ts matches openapi.json byte for byte (F17).
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const committedPath = process.env.AUTOPWN_SCHEMA_PATH
  ? resolve(process.env.AUTOPWN_SCHEMA_PATH)
  : join(root, "src", "shared", "api", "schema.d.ts");
const openapiPath = join(root, "openapi.json");
const bin = join(root, "node_modules", ".bin", process.platform === "win32" ? "openapi-typescript.cmd" : "openapi-typescript");

const dir = mkdtempSync(join(tmpdir(), "autopwn-schema-check-"));
const outPath = join(dir, "schema.d.ts");
try {
  execFileSync(bin, [openapiPath, "-o", outPath], { cwd: root, stdio: "pipe" });
  const expected = readFileSync(outPath);
  const actual = readFileSync(committedPath);
  if (!expected.equals(actual)) {
    console.error("ERROR: src/shared/api/schema.d.ts is out of sync with openapi.json — run `npm run gen`.");
    process.exit(1);
  }
  console.log("OK: schema.d.ts matches openapi.json byte for byte");
} finally {
  rmSync(dir, { recursive: true, force: true });
}
