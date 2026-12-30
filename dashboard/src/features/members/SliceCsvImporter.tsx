// Atomic bulk CSV student slice importer: preview all row errors before saving all-or-nothing.

import { useState, type ChangeEvent } from "react";

import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { Button } from "../../shared/ui/Button";
import { Card } from "../../shared/ui/Card";

type SliceBatchPreviewOut = components["schemas"]["SliceBatchPreviewOut"];

function formatSlice(entries: string[]): string {
  return entries.length > 0 ? entries.join(", ") : "— (read-only)";
}

export function SliceCsvImporter({
  labId,
  onApplied,
  onCancel,
}: {
  labId: string;
  onApplied: (summary: string) => void;
  onCancel: () => void;
}) {
  const [csv, setCsv] = useState("");
  const [preview, setPreview] = useState<SliceBatchPreviewOut | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const handleFile = async (e: ChangeEvent<HTMLInputElement>): Promise<void> => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setCsv(text);
    setPreview(null);
    setError("");
  };

  const runPreview = async (): Promise<void> => {
    if (!csv.trim() || busy) return;
    setBusy(true);
    setError("");
    try {
      const { data, error: e } = await client.POST("/api/labs/{lab_id}/members/slices/preview", {
        params: { path: { lab_id: labId } },
        body: { csv },
      });
      if (e || !data) {
        setPreview(null);
        setError(problemText(e, "Could not preview slice CSV."));
        return;
      }
      setPreview(data);
    } catch (e) {
      setPreview(null);
      setError(problemText(e, "Could not preview slice CSV."));
    } finally {
      setBusy(false);
    }
  };

  const runApply = async (): Promise<void> => {
    if (!preview || !preview.valid || preview.summary.changed === 0 || busy) return;
    setBusy(true);
    setError("");
    try {
      const { data, error: e } = await client.POST("/api/labs/{lab_id}/members/slices/apply", {
        params: { path: { lab_id: labId } },
        body: { csv, snapshot_hash: preview.snapshot_hash },
      });
      if (e || !data) {
        setError(problemText(e, "Could not apply slice batch."));
        return;
      }
      onApplied(
        `Applied slice batch: ${data.updated} updated, ${data.cleared} cleared to read-only, ${data.unchanged} unchanged.`,
      );
    } catch (e) {
      setError(problemText(e, "Could not apply slice batch."));
    } finally {
      setBusy(false);
    }
  };

  const canApply = Boolean(preview && preview.valid && preview.summary.changed > 0 && !busy);

  return (
    <Card>
      <div className="stack-sm p-card">
        <div className="row wrap row-between gap-2">
          <span className="b s14">Bulk assign student slices (CSV)</span>
          <label className="s12 t3 pointer">
            <span>Upload .csv: </span>
            <input
              type="file"
              accept=".csv,text/csv"
              aria-label="Upload slice CSV file"
              onChange={(e) => void handleFile(e)}
            />
          </label>
        </div>

        <label className="field">
          <span className="field-lbl">
            CSV with header <span className="mono">username,slice</span> (separate multiple IPs/CIDRs with{" "}
            <span className="mono">;</span> or spaces; use <span className="mono">NONE</span> to clear to read-only)
          </span>
          <textarea
            className="in mono"
            aria-label="Student slices CSV"
            rows={5}
            value={csv}
            placeholder={"username,slice\nana,172.30.66.10;172.30.66.11\nben,NONE"}
            onChange={(e) => {
              setCsv(e.target.value);
              setPreview(null);
              setError("");
            }}
          />
        </label>

        {error && <p className="s13 status-error" role="alert">{error}</p>}

        <div className="row wrap gap-2">
          <Button disabled={busy || !csv.trim()} onClick={() => void runPreview()}>
            {busy && !preview ? "Validating…" : "Preview changes"}
          </Button>
          {preview && (
            <Button variant="p" disabled={!canApply} onClick={() => void runApply()}>
              {busy ? "Applying…" : `Apply batch (${preview.summary.changed})`}
            </Button>
          )}
          <Button variant="g" disabled={busy} onClick={onCancel}>Cancel</Button>
        </div>

        {preview && (
          <div className="stack-sm pt-2 bt-line">
            <div className="row wrap gap-2" role="status">
              <span className="chip">Total: {preview.summary.total}</span>
              <span className="chip">Changed: {preview.summary.changed}</span>
              <span className="chip">Cleared: {preview.summary.cleared}</span>
              <span className="chip">Unchanged: {preview.summary.unchanged}</span>
              <span className={`chip${preview.summary.errors > 0 ? " bad" : " ac"}`}>
                Errors: {preview.summary.errors}
              </span>
            </div>

            {!preview.valid && (
              <p className="s13 status-error" role="alert">
                Fix all {preview.summary.errors} row error(s) and preview again — no changes will be saved while any row is invalid.
              </p>
            )}

            <div className="scroll">
              <table className="tbl" aria-label="Slice allocation preview">
                <thead>
                  <tr>
                    <th>Row</th>
                    <th>Username</th>
                    <th>Current slice</th>
                    <th>New slice</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {preview.rows.map((r) => (
                    <tr key={`${r.row_number}-${r.username}`}>
                      <td className="mono num">{r.row_number}</td>
                      <td className="mono">{r.username || "—"}</td>
                      <td className="mono s12">{formatSlice(r.current_slice)}</td>
                      <td className="mono s12">{r.action === "error" ? "—" : formatSlice(r.next_slice)}</td>
                      <td className="s12">
                        {r.action === "error" ? (
                          <span className="status-error">{r.errors.join("; ")}</span>
                        ) : (
                          <span className="col gap-1">
                            <span className="b">{r.action}</span>
                            {r.warning && <span className="status-error">{r.warning}</span>}
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </Card>
  );
}
