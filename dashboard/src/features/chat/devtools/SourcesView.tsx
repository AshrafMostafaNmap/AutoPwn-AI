// Safe inert React view for devtools.sources envelopes (scripts, URLs, DOM snippets).

import { formatCapturedAt, formatSafeText, isRecord, type DevToolsEnvelope } from "./envelopes";

export function SourcesView({
  envelopes,
  onJumpToFlow,
}: {
  envelopes: DevToolsEnvelope[];
  onJumpToFlow?: (flowId: number) => void;
}) {
  if (envelopes.length === 0) {
    return <p className="devtools-empty">No script or source captures yet. Run browser_inspect_sources to collect scripts and snippets.</p>;
  }

  return (
    <div className="col devtools-body">
      {envelopes.map((env, idx) => {
        const scripts = Array.isArray(env.data.scripts) ? env.data.scripts : [];
        return (
          <section key={`${env.origin}-${env.captured_at}-${idx}`} className="card col devtools-card">
            <div className="row devtools-meta">
              <span className="b mono s12">{env.subkind || "sources"}</span>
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
            {scripts.length > 0 ? (
              <div className="col" style={{ gap: 8 }}>
                {scripts.map((item, si) => {
                  if (isRecord(item)) {
                    const url = typeof item.url === "string" ? item.url : `script-${si}`;
                    const snippet = item.snippet ?? item.source ?? item.text;
                    return (
                      <div key={si} className="col" style={{ gap: 4 }}>
                        <span className="mono s12 b el">{url}</span>
                        {snippet !== undefined && (
                          <pre className="raw mono">{formatSafeText(snippet)}</pre>
                        )}
                      </div>
                    );
                  }
                  return <pre key={si} className="raw mono">{formatSafeText(item)}</pre>;
                })}
              </div>
            ) : (
              <pre className="raw mono">{formatSafeText(env.data)}</pre>
            )}
          </section>
        );
      })}
    </div>
  );
}
