// The "N of M" now bar above the chat with segmented .cells progress strip.

import { progress, type Store, tasksOf, useSlice } from "./session-store";
import { cellClass, sq } from "./status";

export function NowBar({ store, onOpen }: { store: Store; onOpen: () => void }) {
  const plan = useSlice(store, (s) => s.plan);
  const approvedRev = useSlice(store, (s) => s.approvedRev);
  const p = progress(plan);
  if (approvedRev === null || p.total === 0) return null;
  const tasks = tasksOf(plan);

  return (
    <button type="button" className="now" onClick={onOpen} aria-label="Open tasks">
      <span className={`sq ${sq(p.task?.status ?? "done")}`.trim()} style={{ margin: 0 }} />
      <span className="el" aria-live="polite">{p.task ? p.task.title : "All tasks done"}</span>
      <span className="sp" />
      <span className="cells" aria-hidden="true">
        {tasks.slice(0, 12).map((t) => <i key={t.id} className={cellClass(t.status) || undefined} />)}
      </span>
      <span className="t3 num">{p.current} of {p.total}</span>
    </button>
  );
}
