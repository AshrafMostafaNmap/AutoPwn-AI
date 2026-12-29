import fs from "node:fs";

const raw = fs.readFileSync(0, "utf8").trim();
let payload = {};
try {
  payload = raw ? JSON.parse(raw) : {};
} catch {
  process.stdout.write(JSON.stringify({ decision: "allow" }));
  process.exit(0);
}

const tool = String(payload?.toolCall?.name ?? "").toLowerCase();
const args = payload?.toolCall?.args ?? {};
const normPath = String(args.Path ?? args.path ?? "").replace(/[\\/]+/g, "/");
const cmd = String(args.CommandLine ?? args.command ?? "");

function deny(reason) {
  process.stdout.write(JSON.stringify({ decision: "deny", reason }));
  process.exit(0);
}

const isSecretPath = (p) => {
  const base = p.split("/").pop() ?? "";
  if (!base) return false;
  if (/server_login.*\.txt$/i.test(base)) return true;
  if (base === ".env" || (/^\.env\./i.test(base) && !/example$/i.test(base))) return true;
  return false;
};

const isForwardMigration = (p) =>
  /(^|\/)autopwn\/db\/migrations\/versions\/(?!000[012]_)\d{4}_[a-z0-9_]+\.py$/i.test(p);

if (
  (tool === "edit_file" || tool === "write_file") &&
  /(^|\/)autopwn\/db\/migrations\//i.test(normPath) &&
  !isForwardMigration(normPath)
) {
  deny(
    "Migration immutability guard: 0001_initial.py, 0002_lab_requests.py, and migration scaffolding cannot be edited; only ADR-approved forward migrations (0003_*.py+) are allowed.",
  );
}

if ((tool === "read_file" || tool === "edit_file" || tool === "write_file") && isSecretPath(normPath)) {
  deny("Secret hygiene guard: never read or edit .env or *Server_Login*.txt secret files.");
}

if (tool === "run_command") {
  if (/\bgit\s+add\s+(\.|-A|--all)\b/i.test(cmd)) {
    deny("Git hygiene guard: stage files by explicit path only (never git add . / -A).");
  }
  if (/\bgit\s+clean\b/i.test(cmd)) {
    deny("Git hygiene guard: git clean is forbidden in this repository.");
  }
  if (/server_login/i.test(cmd) && /\b(cat|type|get-content|gc|head|tail|more|less)\b/i.test(cmd)) {
    deny("Secret hygiene guard: do not print credential files.");
  }
}

process.stdout.write(JSON.stringify({ decision: "allow" }));
