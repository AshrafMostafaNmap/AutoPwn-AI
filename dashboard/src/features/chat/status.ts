// Shared status and mode visual mappings for the chat workspace.

export const MODE_LABEL: Record<string, string> = {
  plan: "Plan",
  execute: "Execute",
  validate: "Validate",
};

export const MODE_PIPS: Record<string, number> = {
  plan: 1,
  execute: 2,
  validate: 3,
};

export function sq(status: string): string {
  return status === "in_progress" || status === "running" ? "run"
    : status === "awaiting_approval" || status === "queued" ? "wait"
      : status === "done" || status === "completed" ? "done"
        : status === "failed" ? "bad" : "";
}

export function cellClass(status: string): string {
  if (status === "done" || status === "skipped") return "f";
  if (status === "in_progress") return "r";
  if (status === "awaiting_approval") return "w";
  return "";
}
