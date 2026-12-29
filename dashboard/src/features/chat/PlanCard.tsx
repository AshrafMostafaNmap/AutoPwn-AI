// Plan card, plan diff note, and clarifying question card inside the chat transcript.

import { useEffect, useRef, useState, type FormEvent } from "react";

import { Button } from "../../shared/ui/Button";
import { Icon, PATHS } from "../../shared/ui/Icon";
import { planDiff, type Store, tasksOf, useSlice } from "./session-store";

export function PlanCard({ store, canApprove, onApprove, onChange, onRequestChange }: {
  store: Store;
  canApprove: boolean;
  onApprove: (rev: number) => void;
  onChange: () => void;
  onRequestChange?: (note: string) => void;
}) {
  const plan = useSlice(store, (s) => s.plan);
  const planRev = useSlice(store, (s) => s.planRev);
  const approvedRev = useSlice(store, (s) => s.approvedRev);
  const status = useSlice(store, (s) => s.status);
  const awaiting = planRev > (approvedRev ?? 0);
  const [manual, setManual] = useState<{ rev: number; approved: number | null; open: boolean } | null>(null);
  const [editing, setEditing] = useState(false);
  const [note, setNote] = useState("");
  const revInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (editing) revInputRef.current?.focus();
  }, [editing]);

  if (!plan) return null;
  const open = manual && manual.rev === planRev && manual.approved === approvedRev ? manual.open : awaiting;
  const tasks = tasksOf(plan);
  const revTag = planRev > 0 ? `Rev ${planRev}` : "";
  const subtitle = awaiting
    ? "needs your approval"
    : `Approved, ${tasks.length} ${tasks.length === 1 ? "task" : "tasks"}`;

  const submitRevision = (e: FormEvent): void => {
    e.preventDefault();
    const text = note.trim();
    if (!text) return;
    setNote("");
    setEditing(false);
    if (onRequestChange) onRequestChange(text);
    else onChange();
  };

  return (
    <div className="card rise">
      <button type="button" className="row" style={{ width: "100%", padding: "13px 18px", fontSize: 14 }}
        onClick={() => setManual({ rev: planRev, approved: approvedRev, open: !open })} aria-expanded={open}>
        <span className="sb">Plan</span>
        {revTag && <span className="s12 mono t3">{revTag}</span>}
        <span className="t3">· {subtitle}</span>
        <span className="sp" />
        <span className="t3" style={{ display: "grid", transition: "transform .2s", transform: `rotate(${open ? 180 : 0}deg)` }}>
          <Icon path={PATHS.down} />
        </span>
      </button>
      {open && (
        <div className="col" style={{ padding: "0 18px 8px", gap: 6 }}>
          {plan.goal && <p className="s13 t2" style={{ marginBottom: 4 }}>{plan.goal}</p>}
          <ol>
            {tasks.map((t, i) => (
              <li key={t.id} style={{
                display: "grid", gridTemplateColumns: "14px minmax(0,1fr) auto",
                gap: 12, padding: "8px 0", fontSize: 14, lineHeight: 1.5,
              }}>
                <span className="t3 num">{i + 1}</span>
                <span className="col" style={{ gap: 3, minWidth: 0 }}>
                  <span className="b">{t.title}</span>
                  {t.why && <span className="t3 s13">{t.why}</span>}
                  {(t.tools.length > 0 || t.targets.length > 0) && (
                    <span className="row" style={{ gap: 6, flexWrap: "wrap", marginTop: 2 }}>
                      {t.tools.map((tool) => <span key={tool} className="chip mono">{tool}</span>)}
                      {t.targets.map((target) => <span key={target} className="s12 mono t3">{target}</span>)}
                    </span>
                  )}
                </span>
                <span className="s13 t3">{t.status === "pending" ? t.klass : t.status.replace(/_/g, " ")}</span>
              </li>
            ))}
          </ol>
        </div>
      )}
      {open && canApprove && editing && (
        <form onSubmit={submitRevision} className="row" style={{ padding: "4px 18px 16px", gap: 6, flexWrap: "wrap" }}>
          <input
            ref={revInputRef}
            className="in sp"
            aria-label="Plan revision details"
            placeholder="Describe what to change (targets, tools, depth)…"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
          <Button variant="p" type="submit" disabled={!note.trim() || status === "running"}>Send revision</Button>
          <Button variant="g" type="button" onClick={() => { setEditing(false); setNote(""); }}>Cancel</Button>
        </form>
      )}
      {awaiting && canApprove && !editing && (
        <div className="row" style={{ padding: "8px 18px 18px", gap: 6 }}>
          <Button variant="p" onClick={() => onApprove(planRev)} disabled={status === "running"}>Approve plan</Button>
          <Button variant="g" onClick={() => { if (onRequestChange) setEditing(true); else onChange(); }}>Change plan</Button>
        </div>
      )}
      {!awaiting && open && canApprove && !editing && onRequestChange && (
        <div className="row" style={{ padding: "4px 18px 14px", gap: 6 }}>
          <Button variant="g" onClick={() => setEditing(true)}>Revise plan</Button>
        </div>
      )}
    </div>
  );
}

export function QuestionCard({ store, onAnswer }: { store: Store; onAnswer: (text: string) => void }) {
  const question = useSlice(store, (s) => s.question);
  if (!question) return null;
  return (
    <div className="card rise col" style={{ padding: "15px 18px 12px", gap: 10 }}>
      <span className="sb" style={{ fontSize: 14 }}>{question.question}</span>
      <div className="hl col">
        {question.options.map((opt) => (
          <button key={opt} type="button" className="opt" onClick={() => onAnswer(opt)}>
            <span className="sp"><span className="b">{opt}</span></span>
            <span className="t3"><Icon path={PATHS.right} /></span>
          </button>
        ))}
      </div>
    </div>
  );
}

export function PlanDiffNote({ store }: { store: Store }) {
  const plan = useSlice(store, (s) => s.plan);
  const prev = useSlice(store, (s) => s.prevPlan);
  const diff = planDiff(prev, plan);
  if (!diff) return null;
  const parts = [
    diff.added.length ? `added ${diff.added.join(", ")}` : "",
    diff.removed.length ? `removed ${diff.removed.join(", ")}` : "",
    diff.changed.length ? `changed ${diff.changed.join(", ")}` : "",
  ].filter(Boolean);
  return <p className="s13 rise" style={{ color: "var(--ac)" }} role="status">Plan changed — {parts.join("; ")}.</p>;
}

export function PlanApprovalBanner({
  store,
  canApprove,
  onOpenPlan,
  onApprove,
}: {
  store: Store;
  canApprove: boolean;
  onOpenPlan: () => void;
  onApprove: (rev: number) => void;
}) {
  const plan = useSlice(store, (s) => s.plan);
  const planRev = useSlice(store, (s) => s.planRev);
  const approvedRev = useSlice(store, (s) => s.approvedRev);
  const status = useSlice(store, (s) => s.status);
  if (!plan || planRev <= (approvedRev ?? 0)) return null;
  const count = tasksOf(plan).length;
  return (
    <div className="card plan-banner rise" role="region" aria-label="Plan awaiting approval">
      <div className="row wrap gap-2" style={{ alignItems: "center" }}>
        <span className="sb s13">Plan Rev {planRev}</span>
        <span className="s13 t3 sp">
          {count} {count === 1 ? "task" : "tasks"} awaiting review
        </span>
        <Button variant="g" type="button" onClick={onOpenPlan}>View Plan</Button>
        {canApprove && (
          <Button
            variant="p"
            type="button"
            disabled={status === "running"}
            onClick={() => onApprove(planRev)}
          >
            Approve plan
          </Button>
        )}
      </div>
    </div>
  );
}
