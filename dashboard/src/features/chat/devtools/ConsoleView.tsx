// Safe inert React view for devtools.console envelopes (logs, errors, warnings).

import { formatCapturedAt, formatSafeText, isRecord, type DevToolsEnvelope } from "./envelopes";

export function ConsoleView({
  envelopes,
  onJumpToFlow,
}: {
  envelopes: DevToolsEnvelope[];
  onJumpToFlow?: (flowId: number) => void;
}) {
  if (envelopes.length === 0) {
    return <p className="devtools-empty">No console logs or errors captured yet. Run browser_eval_capture to record runtime console output.</p>;
  }

  return (
    <div className="col devtools-body">
      {envelopes.map((env, idx) => {
        const messages = Array.isArray(env.data.messages)
          ? env.data.messages
          : Array.isArray(env.data.logs)
            ? env.data.logs
            : [];
        return (
          <section key={`${env.origin}-${env.captured_at}-${idx}`} className="card col devtools-card">
            <div className="row devtools-meta">
              <span className="b mono s12">{env.subkind || "console"}</span>
              {env.origin && <span className="mono s12 t3 el sp">{env.origin}</span>}
              {!env.origin && <span className="sp" />}
              {env.truncated && <span className="chip s12">truncated</span>}
              {env.captured_at && <span className="s12 t3 mono">{formatCapturedAt(env.captured_at)}</span>}
              {env.flow_id != null && onJumpToFlow && (
                <button type="button" className="btn g s12 devtools-jump" onClick={() => onJumpToFlow(env.flow_id!)}>
                  Flow #{env.flow_id}
                </button>
              )}
            </div>
            {messages.length > 0 ? (
              <ol className="col" style={{ gap: 6 }}>
                {messages.map((item, mi) => {
                  if (isRecord(item)) {
                    const level = typeof item.level === "string" && item.level
                      ? item.level
                      : typeof item.type === "string" && item.type
                        ? item.type
                        : "log";
                    const text = formatSafeText(item.text ?? item.message ?? item);
                    const isErr = level === "error";
                    const isWarn = level === "warn" || level === "warning";
                    return (
                      <li key={mi} className="col devtools-log-row">
                        <span className={`s12 mono${isErr ? " devtools-err" : isWarn ? " devtools-warn" : " t3"}`}>{level}</span>
                        <pre className="raw mono">{text}</pre>
                      </li>
                    );
                  }
                  return (
                    <li key={mi}>
                      <pre className="raw mono">{formatSafeText(item)}</pre>
                    </li>
                  );
                })}
              </ol>
            ) : (
              <pre className="raw mono">{formatSafeText(env.data)}</pre>
            )}
          </section>
        );
      })}
    </div>
  );
}
