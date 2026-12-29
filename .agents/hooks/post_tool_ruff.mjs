import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const raw = fs.readFileSync(0, "utf8").trim();
let payload = {};
try {
  payload = raw ? JSON.parse(raw) : {};
} catch {
  process.stdout.write("{}");
  process.exit(0);
}

const args = payload?.toolCall?.args ?? {};
const filePath = String(args.Path ?? args.path ?? "");
const norm = filePath.replace(/\\/g, "/");

if (!norm.endsWith(".py") || !/(^|\/)(autopwn|tests|tools)\//.test(norm)) {
  process.stdout.write("{}");
  process.exit(0);
}

let res;
if (process.platform === "win32") {
  const m = /^([A-Za-z]):\/(.*)$/.exec(norm);
  if (!m) {
    process.stdout.write("{}");
    process.exit(0);
  }
  const wslPath = `/mnt/${m[1].toLowerCase()}/${m[2]}`;
  res = spawnSync(
    "wsl.exe",
    ["-e", "bash", "-lc", 'bin="${VENV:-$HOME/.venvs/autopwn}/bin/ruff"; [ -x "$bin" ] && "$bin" check --no-cache "$1"', "--", wslPath],
    { encoding: "utf8", timeout: 10_000 },
  );
} else {
  const venvRuff = path.join(os.homedir(), ".venvs", "autopwn", "bin", "ruff");
  const bin = fs.existsSync(venvRuff) ? venvRuff : "ruff";
  res = spawnSync(bin, ["check", "--no-cache", filePath], { encoding: "utf8", timeout: 10_000 });
}

if (res && res.status && res.status !== 0) {
  const detail = `${res.stdout ?? ""}${res.stderr ?? ""}`.trim().slice(0, 1500);
  if (detail) {
    process.stdout.write(JSON.stringify({ overwriteResult: `File updated, but ruff reported issues:\n${detail}` }));
    process.exit(0);
  }
}

process.stdout.write("{}");
