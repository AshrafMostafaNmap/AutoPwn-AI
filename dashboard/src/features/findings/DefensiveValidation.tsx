import { useState, type FormEvent } from "react";

import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { when } from "../../shared/lib/format";
import { Button } from "../../shared/ui/Button";
import { Dropdown } from "../../shared/ui/Dropdown";

type Assessment = components["schemas"]["DefensiveOutcomeOut"];
type Comparison = components["schemas"]["AssessmentComparisonOut"];
type Delta = components["schemas"]["ResilienceDeltaOut"];
type Outcome = Assessment["outcome"];
export type AssessmentForm = "new" | Assessment;

const OUTCOME_OPTIONS = [
  ["missed", "missed"],
  ["logged", "logged"],
  ["alerted", "alerted"],
  ["detected", "detected"],
  ["responded", "responded"],
  ["prevented", "prevented"],
] as const;

const RESULTS: Record<Comparison["result"], string> = {
  improved: "Improved",
  regressed: "Regressed",
  mixed: "Mixed",
  unchanged: "Unchanged",
  insufficient_data: "Insufficient data",
};

function ComparisonRow({ label, comparison }: { label: string; comparison: Comparison }) {
  const delta = comparison.latency_delta_s;
  const latency = delta === null ? "Latency unavailable" : `Latency ${delta > 0 ? "+" : ""}${delta}s`;
  return (
    <div className="raw col">
      <strong>{label} · {RESULTS[comparison.result]}</strong>
      <span>{comparison.first_outcome} → {comparison.latest_outcome} · {latency}</span>
    </div>
  );
}

export function DefensiveValidation({ entries, delta, onRevise }: {
  entries: Assessment[];
  delta: Delta | null;
  onRevise?: (entry: Assessment) => void;
}) {
  if (entries.length === 0) return null;
  const superseded = new Set(entries.map((entry) => entry.revises));
  const hasCycle = entries.some((entry) => entry.cycle != null);
  return (
    <section className="col defensive-section" aria-label="Defensive validation">
      <h3 className="s13 b">Defensive validation</h3>
      {!onRevise && <p className="s12 cap">Read-only defensive assessment record.</p>}
      {delta ? (
        <>
          <ComparisonRow label="Since baseline" comparison={delta} />
          {delta.assessments > 2 && <ComparisonRow label="Since previous cycle" comparison={delta.previous_cycle} />}
        </>
      ) : (
        <p className="s13 t3">{hasCycle ? "Baseline established." : "Historical assessments have no recorded cycle."}</p>
      )}
      {entries.map((entry, index) => (
        <div key={`${entry.sha256}:${index}`} className="raw col assessment">
          <div className="row assessment-meta">
            <span className="chip">{entry.outcome}</span>
            {entry.detection_latency_s !== null && <span className="s12 mono num">{entry.detection_latency_s}s</span>}
            <span className="sp" />
            <span className="s12 t3">{entry.recorded_by} · {when(entry.recorded_at)}</span>
          </div>
          {entry.cycle == null ? <span className="s12 t3">Historical record</span> : (
            <span className="s12 t3">
              Cycle {entry.cycle}{entry.revises ? ` · Revision ${(entry.revision ?? 1) - 1}` : ""}
              {superseded.has(entry.sha256) ? " · Superseded" : ""}
            </span>
          )}
          {entry.detection_rule && <span className="s12 mono">Rule: {entry.detection_rule}</span>}
          {entry.tuning_notes && <span className="s12 t2">{entry.tuning_notes}</span>}
          {entry.attack_techniques.length > 0 && (
            <div className="row assessment-meta">
              {entry.attack_techniques.map((tid) => <span key={tid} className="chip mono">{tid}</span>)}
            </div>
          )}
          {onRevise && entry.cycle != null && !superseded.has(entry.sha256) && (
            <Button variant="g" onClick={() => onRevise(entry)}>Correct cycle {entry.cycle}</Button>
          )}
        </div>
      ))}
    </section>
  );
}

export function DefensiveForm({ id, assessment, onCancel, onSaved }: {
  id: string;
  assessment: AssessmentForm;
  onCancel: () => void;
  onSaved: (message: string) => void;
}) {
  const previous = assessment === "new" ? null : assessment;
  const [outcome, setOutcome] = useState<Outcome>(previous?.outcome ?? "detected");
  const [latency, setLatency] = useState(previous?.detection_latency_s?.toString() ?? "");
  const [rule, setRule] = useState(previous?.detection_rule ?? "");
  const [techniques, setTechniques] = useState(previous?.attack_techniques.join(", ") ?? "");
  const [notes, setNotes] = useState(previous?.tuning_notes ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const save = async (event: FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const { error: e } = await client.POST("/api/findings/{finding_id}/defensive", {
        params: { path: { finding_id: id } },
        body: {
          outcome, detection_latency_s: latency ? Number(latency) : null, detection_rule: rule.trim(),
          tuning_notes: notes.trim(), attack_techniques: techniques.trim().split(/[,\s]+/).filter(Boolean),
          new_cycle: previous === null, revises: previous?.sha256,
        },
      });
      if (e) { setError(problemText(e)); return; }
      onSaved(previous ? "Defensive assessment corrected." : "Defensive assessment recorded.");
    } catch (e) {
      setError(problemText(e, "Could not save the assessment."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="col rise defensive-section" onSubmit={(event) => void save(event)}>
      <h3 className="s13 b">{previous ? `Correct defensive cycle ${previous.cycle}` : "Record a new defensive cycle"}</h3>
      <div className="row assessment-meta">
        <div className="sp">
          <Dropdown
            label="Outcome"
            ariaLabel="Defensive outcome"
            value={outcome}
            options={OUTCOME_OPTIONS}
            onChange={setOutcome}
          />
        </div>
        <label className="field">
          <span className="field-lbl">Latency (s)</span>
          <input className="in num assessment-latency" type="number" min={0} max={86400} step="any"
            value={latency} onChange={(event) => setLatency(event.target.value)} />
        </label>
      </div>
      <input className="in mono" aria-label="Detection rule" placeholder="Detection rule"
        maxLength={300} value={rule} onChange={(event) => setRule(event.target.value)} />
      <input className="in mono" aria-label="ATT&CK techniques" placeholder="ATT&CK IDs (e.g. T1190)"
        value={techniques} onChange={(event) => setTechniques(event.target.value)} />
      <input className="in" aria-label="Tuning notes" placeholder="Tuning notes"
        maxLength={2000} value={notes} onChange={(event) => setNotes(event.target.value)} />
      {error && <p className="status-error s13" role="alert">{error}</p>}
      <div className="row assessment-meta">
        <Button type="submit" variant="p" disabled={busy}>{previous ? "Save correction" : "Save outcome"}</Button>
        <Button type="button" variant="g" disabled={busy} onClick={onCancel}>Cancel</Button>
      </div>
    </form>
  );
}
