// Safe inert React view for devtools.application envelopes (cookies, storage, IndexedDB).

import { formatCapturedAt, formatSafeText, isRecord, type DevToolsEnvelope } from "./envelopes";

function StorageTable({ title, rows }: { title: string; rows: Array<[string, string]> }) {
  if (rows.length === 0) return null;
  return (
    <div className="col" style={{ gap: 4 }}>
      <span className="s12 t3">{title}</span>
      <div className="md-table-wrap">
        <table className="md-table">
          <thead>
            <tr>
              <th>Key</th>
              <th>Value</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(([k, v], i) => (
              <tr key={`${k}-${i}`}>
                <td className="mono">{k}</td>
                <td className="mono">{v}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function recordRows(raw: unknown): Array<[string, string]> {
  if (!isRecord(raw)) return [];
  return Object.entries(raw).map(([k, v]) => [k, formatSafeText(v)]);
}

function cookieRows(raw: unknown): Array<[string, string]> {
  if (!Array.isArray(raw)) return [];
  return raw.map((item, i) => {
    if (isRecord(item)) {
      const name = typeof item.name === "string" ? item.name : `cookie-${i}`;
      return [name, formatSafeText(item.value ?? item)];
    }
    return [`cookie-${i}`, formatSafeText(item)];
  });
}

export function ApplicationView({
  envelopes,
  onJumpToFlow,
}: {
  envelopes: DevToolsEnvelope[];
  onJumpToFlow?: (flowId: number) => void;
}) {
  if (envelopes.length === 0) {
    return <p className="devtools-empty">No application storage captures yet. Run browser_inspect_storage to inspect cookies and storage.</p>;
  }

  return (
    <div className="col devtools-body">
      {envelopes.map((env, idx) => {
        const cookies = cookieRows(env.data.cookies);
        const local = recordRows(env.data.localStorage ?? env.data.local_storage);
        const session = recordRows(env.data.sessionStorage ?? env.data.session_storage);
        const hasStructured = cookies.length > 0 || local.length > 0 || session.length > 0;
        return (
          <section key={`${env.origin}-${env.captured_at}-${idx}`} className="card col devtools-card">
            <div className="row devtools-meta">
              <span className="b mono s12">{env.subkind || "application"}</span>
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
            <StorageTable title="Cookies" rows={cookies} />
            <StorageTable title="localStorage" rows={local} />
            <StorageTable title="sessionStorage" rows={session} />
            {!hasStructured && (
              <pre className="raw mono">{formatSafeText(env.data)}</pre>
            )}
          </section>
        );
      })}
    </div>
  );
}
