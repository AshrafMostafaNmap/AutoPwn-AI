// Extracted scan schedules panel using Dropdown and ConfirmDialog.

import { useCallback, useEffect, useState } from "react";

import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { lines, when } from "../../shared/lib/format";
import { Button } from "../../shared/ui/Button";
import { Card } from "../../shared/ui/Card";
import { ConfirmDialog } from "../../shared/ui/ConfirmDialog";
import { Dropdown } from "../../shared/ui/Dropdown";
import { Skeleton } from "../../shared/ui/Skeleton";

type Schedule = components["schemas"]["Schedule"];
type Technique = components["schemas"]["NewScan"]["techniques"][number];
type Rate = components["schemas"]["NewScan"]["rate_profile"];

const KIND_OPTIONS = [
  ["hours", "Every N hours"],
  ["daily", "Daily"],
  ["weekly", "Weekly"],
] as const;

export function SchedulesPanel({ labId, staff }: { labId: string; staff: boolean }) {
  const [rows, setRows] = useState<Schedule[] | null>(null);
  const [showNew, setShowNew] = useState(false);
  const [error, setError] = useState("");
  const [confirmDelete, setConfirmDelete] = useState<Schedule | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback((): void => {
    void client.GET("/api/labs/{lab_id}/schedules", { params: { path: { lab_id: labId } } })
      .then(({ data, error: e }) => { if (e) setError(problemText(e)); else setRows(data ?? []); });
  }, [labId]);
  useEffect(load, [load]);

  const toggle = (s: Schedule): void => {
    setError("");
    void client.PATCH("/api/schedules/{schedule_id}", {
      params: { path: { schedule_id: s.id } },
      body: {
        targets: s.targets,
        techniques: s.techniques as Technique[],
        rate_profile: s.rate_profile,
        kind: s.kind,
        every_hours: s.every_hours,
        time_of_day: s.time_of_day,
        weekday: s.weekday,
        enabled: !s.enabled,
      },
    }).then(({ error: e }) => { if (e) setError(problemText(e)); else load(); });
  };

  const remove = (id: string): void => {
    setError("");
    setBusy(true);
    void client.DELETE("/api/schedules/{schedule_id}", { params: { path: { schedule_id: id } } })
      .then(({ error: e }) => { if (e) setError(problemText(e)); else load(); })
      .finally(() => { setBusy(false); setConfirmDelete(null); });
  };

  const desc = (s: Schedule): string =>
    s.kind === "hours" ? `every ${s.every_hours ?? "?"} h`
      : s.kind === "daily" ? `daily at ${s.time_of_day ?? "?"} UTC`
        : `weekly (day ${s.weekday ?? "?"}) at ${s.time_of_day ?? "?"} UTC`;

  return (
    <section className="section-gap">
      <div className="row mb-1">
        <h2 className="sb sp h2-sm">Schedules</h2>
        {staff && <Button onClick={() => setShowNew((v) => !v)}>{showNew ? "Close" : "Add schedule"}</Button>}
      </div>
      {error && <p className="s13 status-error mb-2" role="alert">{error}</p>}
      {staff && showNew && <NewSchedule labId={labId} onDone={() => { setShowNew(false); load(); }} />}
      {rows === null && !error && <Skeleton lines={2} label="Loading schedules…" />}
      {rows?.length === 0 && <p className="t3 s13">No schedules. Scans run only when started by hand.</p>}
      {rows?.map((s) => (
        <div key={s.id} className={`tr ${staff ? "tr-sched" : "tr-sched-ro"}`}>
          <span>
            <span className="b">{desc(s)}</span>
            <br />
            <span className="s13 t3">Next run · {when(s.next_run)} · {s.targets.join(", ") || "full scope"}</span>
          </span>
          {staff ? (
            <>
              <button
                type="button"
                className={`sw${s.enabled ? " on" : ""}`}
                role="switch"
                aria-checked={s.enabled}
                aria-label={s.enabled ? "Disable schedule" : "Enable schedule"}
                onClick={() => toggle(s)}
              />
              <Button variant="g" onClick={() => setConfirmDelete(s)}>Delete</Button>
            </>
          ) : (
            <span className="s12 t3">{s.enabled ? "enabled" : "disabled"}</span>
          )}
        </div>
      ))}

      <ConfirmDialog
        open={confirmDelete !== null}
        title="Delete schedule?"
        message={confirmDelete ? `Delete recurring schedule (${desc(confirmDelete)})? Existing scan results are kept.` : ""}
        confirmLabel="Delete schedule"
        danger
        busy={busy}
        onCancel={() => setConfirmDelete(null)}
        onConfirm={() => { if (confirmDelete) remove(confirmDelete.id); }}
      />
    </section>
  );
}

function NewSchedule({ labId, onDone }: { labId: string; onDone: () => void }) {
  const [kind, setKind] = useState<"hours" | "daily" | "weekly">("daily");
  const [everyHours, setEveryHours] = useState("6");
  const [time, setTime] = useState("02:00");
  const [weekday, setWeekday] = useState("0");
  const [targets, setTargets] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = (): void => {
    const list = lines(targets);
    if (list.length === 0) { setError("Enter at least one target from the lab scope."); return; }
    setBusy(true);
    setError("");
    const body = {
      targets: list,
      techniques: [] as Technique[],
      rate_profile: "balanced" as Rate,
      kind,
      every_hours: kind === "hours" ? Number(everyHours) : null,
      time_of_day: kind === "hours" ? null : time,
      weekday: kind === "weekly" ? Number(weekday) : null,
      enabled: true,
    };
    void client.POST("/api/labs/{lab_id}/schedules", { params: { path: { lab_id: labId } }, body })
      .then(({ error: e }) => { setBusy(false); if (e) setError(problemText(e)); else onDone(); });
  };

  return (
    <Card>
      <div className="stack-sm p-card max-w-sm">
        <Dropdown
          label="How often"
          ariaLabel="Schedule frequency"
          value={kind}
          options={KIND_OPTIONS}
          onChange={setKind}
        />
        {kind === "hours" ? (
          <label className="field">
            <span className="field-lbl">Every (hours)</span>
            <input className="in num" value={everyHours} onChange={(e) => setEveryHours(e.target.value)} />
          </label>
        ) : (
          <label className="field">
            <span className="field-lbl">Time (HH:MM UTC)</span>
            <input className="in" value={time} onChange={(e) => setTime(e.target.value)} />
          </label>
        )}
        {kind === "weekly" && (
          <label className="field">
            <span className="field-lbl">Weekday (0 = Monday)</span>
            <input className="in num" value={weekday} onChange={(e) => setWeekday(e.target.value)} />
          </label>
        )}
        <label className="field">
          <span className="field-lbl">Targets (required; one per line or comma-separated)</span>
          <textarea className="in mono" rows={2} value={targets} onChange={(e) => setTargets(e.target.value)} placeholder="172.30.66.0/24" />
        </label>
        {error && <p className="s13 status-error" role="alert">{error}</p>}
        <div className="row"><Button variant="p" disabled={busy} onClick={submit}>{busy ? "Saving…" : "Add schedule"}</Button></div>
      </div>
    </Card>
  );
}
