// Expandable task row in the Inspector Tasks tab matching design/screens/running.png & dark.png.

import { memo } from "react";

import type { components } from "../../shared/api/schema";
import { Icon } from "../../shared/ui/Icon";
import { ICONS_EXTRA } from "../../shared/ui/icons";
import { ArtifactImage } from "./ArtifactImage";
import { TASK_STATUS_TEXT, type Task } from "./session-store";
import { sq } from "./status";

type ToolRun = components["schemas"]["AgentToolRun"];

function formatDuration(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms)) return "";
  return ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.round(ms)} ms`;
}

function TaskMark({ status }: { status: string }) {
  if (status === "done") return <span className="mk"><Icon path={ICONS_EXTRA.check} size={15} /></span>;
  if (status === "in_progress") return <span className="mk"><span className="bx run" /></span>;
  if (status === "awaiting_approval") return <span className="mk"><span className="bx wait" /></span>;
  if (status === "skipped") return <span className="mk"><span className="bx skip" /></span>;
  if (status === "failed") return <span className="mk" style={{ color: "var(--c4)" }}><Icon path={ICONS_EXTRA.x} size={14} /></span>;
  return <span className="mk"><span className="bx" /></span>;
}

export const TaskRow = memo(function TaskRow({ task, runs, sessionId, open, onToggle }: {
  task: Task;
  runs: ToolRun[];
  sessionId?: string;
  open: boolean;
  onToggle: () => void;
}) {
  const statusText = TASK_STATUS_TEXT[task.status] ?? task.status;
  const active = task.status === "in_progress" || task.status === "awaiting_approval";
  const dim = task.status === "pending" || task.status === "skipped";

  return (
    <li className={`tk${active ? " act" : ""}${dim ? " dim" : ""}`} style={{ padding: "1px 0" }}>
      <button type="button" className="tkb" onClick={onToggle} aria-expanded={open}>
        <TaskMark status={task.status} />
        <span className="tt el sp">{task.title}</span>
        {task.status !== "pending" && <span className="td s12">{statusText}</span>}
      </button>
      {open && (
        <div className="col" style={{ gap: 6, padding: "4px 10px 10px 38px" }}>
          <div className="kv">
            <span>Access</span><span>{task.klass}</span>
            {task.tools.length > 0 && (<><span>Tools</span><span className="mono">{task.tools.join(", ")}</span></>)}
            {task.targets.length > 0 && (<><span>Targets</span><span className="mono">{task.targets.join(", ")}</span></>)}
          </div>
          {task.why && <p className="s13 t3">{task.why}</p>}
          {task.note && <p className="s13 t2">{task.note}</p>}
          {runs.length === 0 ? <p className="s12 t3">No tool runs yet.</p> : runs.map((r) => {
            const dur = formatDuration(r.duration_ms);
            return (
              <div key={r.id} className="col" style={{ gap: 4 }}>
                <div className="row" style={{ gap: 8, fontSize: 13 }}>
                  <span className={`sq ${sq(r.status)}`.trim()} role="img" aria-label={r.status} style={{ margin: 0 }} />
                  <span className="sp mono el">{r.tool}</span>
                  {dur && <span className="s12 mono t3 num">{dur}</span>}
                  <span className="s12 t3">{r.status}</span>
                </div>
                {r.error && (
                  <p className="s12 mono step-err" style={{ marginLeft: 18 }}>{r.error}</p>
                )}
                {sessionId && r.screenshot_ref && (
                  <ArtifactImage sessionId={sessionId} sha={r.screenshot_ref} label={r.tool} compact />
                )}
              </div>
            );
          })}
        </div>
      )}
    </li>
  );
});
