// The WebSocket event contract (events are NOT in OpenAPI, so it is pinned here and checked against
// the Python source by tests/api/test_event_names.py — the P9 renames must not drift).

// Agent-session events: the owner alone hears them (autopwn/services/events.py PRIVATE, 03 §5).
export const AGENT_EVENTS = [
  "plan.proposed",
  "plan.approved",
  "mode.changed",
  "task.updated",
  "tool_run.updated",
  "session.updated",
  "session.compacted",
  "message.delta",
  "question.asked",
] as const;

// Lab-wide events the staff also hear. These are the real kinds the backend publishes (scan progress
// comes from the pipeline via scans.py _emit; approvals/alerts from their services). There is no
// "finding.updated" — findings are read after a scan finishes. T10.4 adds the enforcing pin test.
export const LAB_EVENTS = [
  "scan.started",
  "scan.waiting",
  "scan.finished",
  "scanner.retry",
  "scope.refused",
  "stage.started",
  "stage.finished",
  "approvals.changed",
  "alerts.changed",
] as const;

export type EventKind = (typeof AGENT_EVENTS)[number] | (typeof LAB_EVENTS)[number];

// One stored event, as autopwn/services/events.py _message() frames it.
export interface LabEvent {
  id: number;
  lab_id: string;
  kind: EventKind;
  at: number;
  data: Record<string, unknown>;
}

// Control frames carry no id: "ready" = caught up; "resync" = refetch everything (a gap, 03 §5); "ping" = keepalive.
export interface ControlFrame {
  kind: "ready" | "resync" | "ping";
}

export type ServerFrame = LabEvent | ControlFrame;

export function isControl(frame: ServerFrame): frame is ControlFrame {
  return frame.kind === "ready" || frame.kind === "resync" || frame.kind === "ping";
}
