// Gate the FIRST JavaScript: the entry chunk plus the chunks it statically imports (what the
// browser must fetch before the first paint). Lazy route chunks are excluded. T10.1 budget: 150 KB
// gzipped. Measured from the build manifest, not estimated.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { gzipSync } from "node:zlib";

const DIST = "dist";
const LIMIT_KB = 150;

const manifest = JSON.parse(readFileSync(join(DIST, ".vite", "manifest.json"), "utf8"));
const entry = Object.values(manifest).find((c) => c.isEntry);
if (!entry) {
  console.error("no entry chunk in manifest");
  process.exit(1);
}

const files = new Set();
(function walk(chunk) {
  if (!chunk || files.has(chunk.file)) return;
  files.add(chunk.file);
  for (const name of chunk.imports ?? []) walk(manifest[name]);
})(entry);

let total = 0;
for (const file of files) {
  if (!file.endsWith(".js")) continue;
  total += gzipSync(readFileSync(join(DIST, file))).length;
}

const kb = total / 1024;
console.log(`first JS (entry + ${files.size - 1} static imports): ${kb.toFixed(1)} KB gzip`);
if (total >= LIMIT_KB * 1024) {
  console.error(`FAIL: first JS must be under ${LIMIT_KB} KB gzip`);
  process.exit(1);
}
console.log(`OK: under ${LIMIT_KB} KB`);
