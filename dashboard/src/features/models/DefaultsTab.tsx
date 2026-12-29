// Default model-per-role tab inside Models (uses Dropdown instead of native <select>).

import { invalidateLlmAvailCache } from "../../shared/api/cache";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import { Dropdown } from "../../shared/ui/Dropdown";
import type { LlmConfig, LlmModel } from "./types";

const ROLES = [
  { key: "agent_reason", label: "Agent — reasoning (plan & validate)" },
  { key: "agent_fast", label: "Agent — fast (execute)" },
  { key: "explain", label: "Explain a finding" },
  { key: "summary", label: "Summarize a scan" },
];

export function DefaultsTab({
  cfg,
  approved,
  onChanged,
  setError,
}: {
  cfg: LlmConfig;
  approved: LlmModel[];
  onChanged: () => void;
  setError: (s: string) => void;
}) {
  const options = [
    ["", "none"] as const,
    ...approved.map((m) => [m.id, m.id] as const),
  ];

  const set = (role: string, modelId: string): void => {
    setError("");
    const defaults = { ...cfg.defaults };
    if (modelId) defaults[role] = modelId;
    else delete defaults[role];
    void client.PUT("/api/llm/defaults", { body: { defaults } })
      .then(({ error: e }) => {
        if (e) setError(problemText(e));
        else { invalidateLlmAvailCache(); onChanged(); }
      });
  };

  return (
    <section className="stack-sm max-w-680">
      <h2 className="sb h2-sm">Default model per role</h2>
      {ROLES.map((r) => (
        <div key={r.key} className="row wrap gap-3">
          <span className="sp s13 min-w-180">{r.label}</span>
          <div className="w-280">
            <Dropdown
              ariaLabel={r.label}
              value={cfg.defaults[r.key] ?? ""}
              options={options}
              onChange={(next) => set(r.key, next)}
            />
          </div>
        </div>
      ))}
    </section>
  );
}
