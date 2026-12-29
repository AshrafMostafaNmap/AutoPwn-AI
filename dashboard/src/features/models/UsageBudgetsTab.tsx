// Usage & Budgets tab inside Models: global defaults, per-lab budget override (GET/PUT /api/labs/{id}/budget),
// and aggregated token/cost usage table (GET /api/llm/usage).

import { useEffect, useState } from "react";

import { invalidateLabCache, invalidateLlmAvailCache } from "../../shared/api/cache";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import { Button } from "../../shared/ui/Button";
import { Card } from "../../shared/ui/Card";
import { Dropdown } from "../../shared/ui/Dropdown";
import { Skeleton } from "../../shared/ui/Skeleton";
import type { LabBudget, LabSummary, LlmConfig, LlmUsageItem } from "./types";

export function UsageBudgetsTab({
  cfg,
  onChanged,
  setError,
}: {
  cfg: LlmConfig;
  onChanged: () => void;
  setError: (s: string) => void;
}) {
  const [userDraft, setUserDraft] = useState<string | null>(null);
  const [labDraft, setLabDraft] = useState<string | null>(null);
  const [labs, setLabs] = useState<LabSummary[]>([]);
  const [selectedLab, setSelectedLab] = useState("");
  const [usageRev, setUsageRev] = useState(0);
  const [labBudget, setLabBudget] = useState<LabBudget | null>(null);
  const [labLimitDraft, setLabLimitDraft] = useState("");
  const [usage, setUsage] = useState<LlmUsageItem[] | null>(null);
  const [usageErr, setUsageErr] = useState("");
  const [budgetErr, setBudgetErr] = useState("");

  const user = userDraft ?? String(cfg.user_budget);
  const lab = labDraft ?? String(cfg.lab_budget);

  useEffect(() => {
    let alive = true;
    void client.GET("/api/labs")
      .then(({ data }) => { if (alive && Array.isArray(data)) setLabs(data); })
      .catch(() => undefined);
    return () => { alive = false; };
  }, []);

  useEffect(() => {
    let alive = true;
    const controller = new AbortController();
    void client.GET("/api/llm/usage", {
      params: { query: selectedLab ? { lab_id: selectedLab } : undefined },
      signal: controller.signal,
    }).then(({ data, error: e }) => {
      if (!alive || controller.signal.aborted) return;
      if (e) { setUsageErr(problemText(e, "Could not load usage metrics.")); setUsage([]); return; }
      setUsageErr("");
      setUsage(data?.items ?? []);
    }).catch((e: unknown) => {
      if (!alive || controller.signal.aborted) return;
      setUsageErr(problemText(e, "Could not load usage metrics."));
      setUsage([]);
    });
    return () => {
      alive = false;
      controller.abort();
    };
  }, [selectedLab, usageRev]);

  useEffect(() => {
    if (!selectedLab) return;
    let alive = true;
    const controller = new AbortController();
    void client.GET("/api/labs/{lab_id}/budget", {
      params: { path: { lab_id: selectedLab } },
      signal: controller.signal,
    }).then(({ data, error: e }) => {
      if (!alive || controller.signal.aborted) return;
      if (e) { setBudgetErr(problemText(e, "Could not load lab budget.")); setLabBudget(null); return; }
      if (data) {
        setBudgetErr("");
        setLabBudget(data);
        setLabLimitDraft(String(data.lab_limit ?? 0));
      }
    }).catch((e: unknown) => {
      if (!alive || controller.signal.aborted) return;
      setBudgetErr(problemText(e, "Could not load lab budget."));
      setLabBudget(null);
    });
    return () => {
      alive = false;
      controller.abort();
    };
  }, [selectedLab]);

  const handleSelectLab = (labId: string): void => {
    setSelectedLab(labId);
    setUsageErr("");
    setBudgetErr("");
    if (!labId) {
      setLabBudget(null);
      setLabLimitDraft("");
    }
  };

  const saveGlobal = (): void => {
    setError("");
    void client.PUT("/api/llm/defaults", {
      body: { user_budget: Math.max(0, Number(user) || 0), lab_budget: Math.max(0, Number(lab) || 0) },
    }).then(({ error: e }) => {
      if (e) setError(problemText(e));
      else {
        invalidateLlmAvailCache();
        setUserDraft(null);
        setLabDraft(null);
        onChanged();
      }
    });
  };

  const saveLabBudget = (): void => {
    if (!selectedLab) return;
    setBudgetErr("");
    const nextLimit = Math.max(0, Number(labLimitDraft) || 0);
    void client.PUT("/api/labs/{lab_id}/budget", {
      params: { path: { lab_id: selectedLab } },
      body: { lab_budget: nextLimit },
    }).then(({ data, error: e }) => {
      if (e) { setBudgetErr(problemText(e)); return; }
      invalidateLabCache(selectedLab);
      invalidateLlmAvailCache();
      if (data) {
        setLabBudget(data);
        setLabLimitDraft(String(data.lab_limit ?? nextLimit));
      }
    });
  };

  const labOptions = [
    ["", "All labs"] as const,
    ...labs.map((l) => [l.id, l.name] as const),
  ];

  return (
    <section className="stack-lg">
      <Card className="p-card stack-sm max-w-640">
        <h2 className="sb h2-sm">Default token budgets</h2>
        <div className="row wrap gap-4">
          <label className="field">
            <span className="field-lbl">Per user</span>
            <input className="in num w-170" type="number" min={0} value={user} onChange={(e) => setUserDraft(e.target.value)} />
          </label>
          <label className="field">
            <span className="field-lbl">Per lab</span>
            <input className="in num w-170" type="number" min={0} value={lab} onChange={(e) => setLabDraft(e.target.value)} />
          </label>
          <Button variant="p" className="align-end" onClick={saveGlobal}>Save budgets</Button>
        </div>
      </Card>

      <Card className="p-card stack-sm max-w-640">
        <h2 className="sb h2-sm">Per-lab budget override</h2>
        <Dropdown
          label="Select lab budget"
          ariaLabel="Select lab budget"
          value={selectedLab}
          options={labOptions}
          onChange={handleSelectLab}
        />
        {budgetErr && <p className="s13 status-error" role="alert">{budgetErr}</p>}
        {selectedLab && labBudget && (
          <div className="stack-sm">
            <div className="kv">
              <span>Lab used</span><span className="num">{(labBudget.lab_used ?? 0).toLocaleString()}</span>
              <span>Lab remaining</span><span className="num">{labBudget.lab_left != null ? labBudget.lab_left.toLocaleString() : "Unlimited"}</span>
              <span>Your usage</span><span className="num">{labBudget.user_used.toLocaleString()} / {labBudget.user_limit.toLocaleString()}</span>
            </div>
            <div className="row wrap gap-2">
              <label className="field">
                <span className="field-lbl">Lab token budget override</span>
                <input
                  className="in num w-200"
                  aria-label="Lab token budget override"
                  type="number"
                  min={0}
                  value={labLimitDraft}
                  onChange={(e) => setLabLimitDraft(e.target.value)}
                />
              </label>
              <Button variant="p" className="align-end" onClick={saveLabBudget}>Save lab budget</Button>
            </div>
          </div>
        )}
      </Card>

      <div className="stack-sm">
        <div className="row wrap gap-2">
          <h2 className="sb h2-sm sp">Recent LLM usage</h2>
          <Button variant="g" onClick={() => setUsageRev((r) => r + 1)}>Refresh</Button>
        </div>
        {usageErr && <p className="s13 status-error" role="alert">{usageErr}</p>}
        {usage === null ? (
          !usageErr && <Skeleton lines={3} label="Loading LLM usage…" />
        ) : usage.length === 0 ? (
          !usageErr && <p className="s13 cap">No LLM calls recorded yet.</p>
        ) : (
          <div className="card overflow-x">
            <div className="tbl-min-640">
              <div className="tr th th-plain tr-usage">
                <span>Model</span><span>User · Lab</span><span>Calls</span><span>Tokens (in / out)</span><span>Cost</span>
              </div>
              {usage.map((row) => (
                <div key={`${row.lab_id ?? "deleted"}:${row.user_id}:${row.model}`} className="tr tr-usage">
                  <span className="mono s12 el">{row.model}</span>
                  <span className="s12 cap el">{row.user_id} · {row.lab_id ?? "(deleted lab)"}</span>
                  <span className="num s12">{row.calls}</span>
                  <span className="num s12">{row.tokens_in.toLocaleString()} / {row.tokens_out.toLocaleString()}</span>
                  <span className="num s12">${row.cost.toFixed(4)}</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
