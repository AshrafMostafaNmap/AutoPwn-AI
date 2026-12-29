// Chat view barrel & transcript lists. All agent/tool text renders as safe React nodes
// (never HTML / dangerouslySetInnerHTML) so untrusted target output cannot inject markup.

import { memo, useEffect, useRef, useState } from "react";

import { Icon, PATHS } from "../../shared/ui/Icon";
import { ICONS_EXTRA } from "../../shared/ui/icons";
import { ArtifactImage, type LightboxShot } from "./ArtifactImage";
import { ErrorCard } from "./ErrorCard";
import { detectModelFailureMessage } from "./errors";
import { Markdown } from "./markdown";
import { type AgentMessage, type Step, type Store, useSlice } from "./session-store";
import { buildTimeline } from "./timeline";

export { ArtifactImage } from "./ArtifactImage";

export { Composer } from "./Composer";
export { HttpFlowList } from "./HttpFlowList";
export { Inspector } from "./Inspector";
export { Markdown } from "./markdown";
export { NowBar } from "./NowBar";
export { PlanApprovalBanner, PlanCard, PlanDiffNote, QuestionCard } from "./PlanCard";
export { TaskRow } from "./TaskRow";

function formatDuration(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms)) return "";
  return ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.round(ms)} ms`;
}

function formatElapsed(sec: number): string {
  const whole = Math.max(0, Math.floor(sec));
  if (whole < 60) return `${whole} s`;
  const mins = Math.floor(whole / 60);
  const rem = whole % 60;
  return `${mins}m ${String(rem).padStart(2, "0")}s`;
}

function ElapsedTimer({ startedAtSec }: { startedAtSec?: number }) {
  const epochMs = typeof startedAtSec === "number" && startedAtSec > 1_000_000_000
    ? startedAtSec * 1000
    : null;
  const [tick, setTick] = useState<{ startMs: number; nowMs: number }>(() => {
    const now = Date.now();
    return { startMs: epochMs ?? now, nowMs: now };
  });

  useEffect(() => {
    const id = window.setInterval(() => {
      const now = Date.now();
      setTick((prev) => ({ startMs: epochMs ?? prev.startMs, nowMs: now }));
    }, 1000);
    return () => window.clearInterval(id);
  }, [epochMs]);

  return <span className="s12 mono t3 num">{formatElapsed((tick.nowMs - tick.startMs) / 1000)}</span>;
}

const Bubble = memo(function Bubble({ m, sessionId }: { m: AgentMessage; sessionId?: string }) {
  const [copied, setCopied] = useState(false);
  const copyTimer = useRef<number | undefined>(undefined);

  useEffect(() => () => {
    if (copyTimer.current !== undefined) window.clearTimeout(copyTimer.current);
  }, []);

  if (m.role === "user") {
    return (
      <div className="um rise">
        {sessionId && m.attachments && m.attachments.length > 0 && (
          <div className="msg-attachments">
            {m.attachments.map((att) => (
              <ArtifactImage
                key={att.sha256}
                sessionId={sessionId}
                sha={att.sha256}
                label={att.alt || att.name}
                compact
              />
            ))}
          </div>
        )}
        {m.content}
      </div>
    );
  }
  if (m.role === "assistant" && m.content.trim()) {
    if (detectModelFailureMessage(m.content)) {
      return (
        <div className="am rise">
          <ErrorCard compact raw={m.content} isModelFailure />
        </div>
      );
    }
    const copy = (): void => {
      void navigator.clipboard?.writeText(m.content).then(() => {
        setCopied(true);
        if (copyTimer.current !== undefined) window.clearTimeout(copyTimer.current);
        copyTimer.current = window.setTimeout(() => {
          copyTimer.current = undefined;
          setCopied(false);
        }, 1500);
      }).catch(() => undefined);
    };
    return (
      <div className="am rise">
        <Markdown text={m.content} />
        <div className={`msg-act${copied ? " copied" : ""}`}>
          <button
            type="button"
            className="code-cp row s12"
            style={{ gap: 4 }}
            onClick={copy}
            aria-label={copied ? "Copied message" : "Copy message"}
          >
            <Icon path={copied ? ICONS_EXTRA.check : ICONS_EXTRA.copy} size={12} />
            <span>{copied ? "Copied" : "Copy"}</span>
          </button>
        </div>
      </div>
    );
  }
  if (m.role === "assistant" && m.tool_calls && m.tool_calls.length > 0) {
    const calls = m.tool_calls.filter((tc) => tc.name.trim().length > 0);
    if (calls.length === 0) return null;
    return (
      <div className="am tool-call-row row rise" aria-label="Tool calls">
        <span className="s12 t3">Called</span>
        <div className="tool-call-chips">
          {calls.map((tc, idx) => (
            <span key={tc.id || `${tc.name}-${idx}`} className="chip mono s12 cap-chip">
              {tc.name}
            </span>
          ))}
        </div>
      </div>
    );
  }
  return null;
});

export function MessageList({ store, sessionId }: { store: Store; sessionId?: string }) {
  const messages = useSlice(store, (s) => s.messages);
  return <>{messages.map((m) => <Bubble key={m.id} m={m} sessionId={sessionId} />)}</>;
}

export function StreamingBubble({ store }: { store: Store }) {
  const streaming = useSlice(store, (s) => s.streaming);
  if (!streaming) return null;
  return (
    <div className="am rise">
      <Markdown text={streaming} live />
    </div>
  );
}

export function ThinkingRow({ store }: { store: Store }) {
  const status = useSlice(store, (s) => s.status);
  const streaming = useSlice(store, (s) => s.streaming);
  const hasRunningStep = useSlice(store, (s) => s.steps.some((st) => st.status === "running"));
  if (status !== "running" || streaming || hasRunningStep) return null;
  return (
    <div className="tl rise" role="status">
      <span className="ic"><span className="dots" aria-hidden="true"><i /><i /><i /></span></span>
      <span className="sh sp">Thinking…</span>
      <ElapsedTimer />
    </div>
  );
}

function stepLabel(step: Step): string {
  const verb = step.status === "running" ? "Running" : step.status === "failed" ? "Failed" : "Ran";
  return `${verb} ${step.tool}`;
}

function isVerboseError(err: string): boolean {
  return err.length > 140 || err.includes("\n") || /https?:\/\//i.test(err);
}

const StepRow = memo(function StepRow({
  step,
  sessionId,
  shots,
  onInspect,
}: {
  step: Step;
  sessionId?: string;
  shots?: LightboxShot[];
  onInspect?: () => void;
}) {
  const running = step.status === "running";
  const failed = step.status === "failed";
  const dur = running ? "" : formatDuration(step.durationMs);
  return (
    <div className="col" style={{ gap: 6 }}>
      <button type="button" className="tl rise" onClick={onInspect}>
        <span className="ic" style={failed ? { color: "var(--bad)" } : undefined}>
          {running ? <span className="dot run" /> : <Icon path={failed ? ICONS_EXTRA.x : ICONS_EXTRA.check} size={16} />}
        </span>
        <span className={`el sp${running ? " sh" : ""}`} style={failed ? { color: "var(--bad)" } : undefined}>
          {stepLabel(step)}
        </span>
        {running ? <ElapsedTimer startedAtSec={step.startedAt} /> : dur && <span className="s12 mono t3 num">{dur}</span>}
      </button>
      {step.error && (
        isVerboseError(step.error) ? (
          <div style={{ marginLeft: 30 }}>
            <ErrorCard compact raw={step.error} defaultHeadline={`${step.tool} failed`} isModelFailure={false} />
          </div>
        ) : (
          <p className="s12 mono step-err" style={{ marginLeft: 30 }}>{step.error}</p>
        )
      )}
      {sessionId && step.screenshotRef && (
        <ArtifactImage sessionId={sessionId} sha={step.screenshotRef} label={step.tool} url={step.url} shots={shots} compact />
      )}
    </div>
  );
});

const StepGroup = memo(function StepGroup({
  steps,
  sessionId,
  shots,
  onInspect,
}: {
  steps: Step[];
  sessionId?: string;
  shots: LightboxShot[];
  onInspect?: () => void;
}) {
  const [expanded, setExpanded] = useState(false);

  const finished = steps.filter((s) => s.status !== "running");
  const running = steps.filter((s) => s.status === "running");

  if (finished.length <= 3) {
    return <>{steps.map((st) => <StepRow key={st.id} step={st} sessionId={sessionId} shots={shots} onInspect={onInspect} />)}</>;
  }

  const failedCount = finished.filter((s) => s.status === "failed").length;
  const completedCount = finished.length - failedCount;
  const runningCount = running.length;
  const anyFailed = failedCount > 0;
  const totalMs = finished.reduce((acc, st) => acc + (typeof st.durationMs === "number" && Number.isFinite(st.durationMs) ? st.durationMs : 0), 0);
  const totalDur = totalMs > 0 ? formatDuration(totalMs) : "";
  const recentShots = finished.filter((st) => st.screenshotRef).slice(-2);
  const showBreakdown = failedCount > 0 || runningCount > 0;

  return (
    <>
      <div className="row step-summary-row rise">
        <button type="button" className="tl sp" onClick={() => setExpanded((e) => !e)} aria-expanded={expanded}>
          <span className="ic" style={anyFailed ? { color: "var(--bad)" } : undefined}>
            <Icon path={anyFailed ? ICONS_EXTRA.x : ICONS_EXTRA.check} size={16} />
          </span>
          <span className="el sp">Ran {finished.length} tools</span>
          {totalDur && <span className="s12 mono t3 num">{totalDur}</span>}
          <span className="t3" style={{ display: "grid", transition: "transform .2s", transform: `rotate(${expanded ? 180 : 0}deg)` }}>
            <Icon path={PATHS.down} size={15} />
          </span>
        </button>
        {showBreakdown && (
          <div className="row step-counts" aria-label="Tool step counts">
            {completedCount > 0 && <span className="chip s12 num">{completedCount} done</span>}
            {runningCount > 0 && <span className="chip ac s12 num">{runningCount} running</span>}
            {failedCount > 0 && <span className="chip bad s12 num">{failedCount} failed</span>}
          </div>
        )}
      </div>
      {!expanded && sessionId && recentShots.map((st) => (
        <ArtifactImage key={`shot-${st.id}`} sessionId={sessionId} sha={st.screenshotRef!} label={st.tool} url={st.url} shots={shots} compact />
      ))}
      {expanded && finished.map((st) => <StepRow key={st.id} step={st} sessionId={sessionId} shots={shots} onInspect={onInspect} />)}
      {running.map((st) => <StepRow key={st.id} step={st} sessionId={sessionId} shots={shots} onInspect={onInspect} />)}
    </>
  );
});

export function StepList({ store, sessionId, onInspect }: { store: Store; sessionId?: string; onInspect?: () => void }) {
  const steps = useSlice(store, (s) => s.steps);
  const shots: LightboxShot[] = steps
    .filter((st): st is Step & { screenshotRef: string } => !!st.screenshotRef)
    .map((st) => ({ sha: st.screenshotRef, label: st.tool, url: st.url }));
  return <StepGroup steps={steps} sessionId={sessionId} shots={shots} onInspect={onInspect} />;
}

export function Timeline({
  store,
  sessionId,
  canRetry = false,
  retrying = false,
  onRetry,
  onInspect,
}: {
  store: Store;
  sessionId?: string;
  canRetry?: boolean;
  retrying?: boolean;
  onRetry?: () => void;
  onInspect?: () => void;
}) {
  const messages = useSlice(store, (s) => s.messages);
  const steps = useSlice(store, (s) => s.steps);
  const status = useSlice(store, (s) => s.status);
  const readOnly = useSlice(store, (s) => s.readOnly);

  const entries = buildTimeline(messages, steps);
  const allShots: LightboxShot[] = steps
    .filter((st): st is Step & { screenshotRef: string } => !!st.screenshotRef)
    .map((st) => ({ sha: st.screenshotRef, label: st.tool, url: st.url }));
  const lastEntry = entries[entries.length - 1];
  const lastIsError = lastEntry?.kind === "error_group";

  return (
    <>
      {entries.map((entry, idx) => {
        if (entry.kind === "message") {
          return <Bubble key={entry.key} m={entry.message} sessionId={sessionId} />;
        }
        if (entry.kind === "error_group") {
          const isFinalErr = status === "error" && idx === entries.length - 1;
          return (
            <div key={entry.key} className="am rise">
              <ErrorCard
                compact={!isFinalErr}
                raw={entry.raw}
                isModelFailure
                repeatCount={entry.count}
                onRetry={isFinalErr && canRetry && !readOnly ? onRetry : undefined}
                retryLabel={retrying ? "Retrying…" : "Retry / Continue"}
                retryBusy={retrying}
              />
            </div>
          );
        }
        return (
          <StepGroup
            key={entry.key}
            steps={entry.steps}
            sessionId={sessionId}
            shots={allShots}
            onInspect={onInspect}
          />
        );
      })}
      {status === "error" && !readOnly && !lastIsError && (
        <ErrorCard
          raw="The run stopped on an error. Retry to continue from the last checkpoint."
          defaultHeadline="Run stopped on an error"
          isModelFailure={false}
          onRetry={canRetry ? onRetry : undefined}
          retryLabel={retrying ? "Retrying…" : "Retry / Continue"}
          retryBusy={retrying}
        />
      )}
    </>
  );
}
