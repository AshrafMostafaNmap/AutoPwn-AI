// Reusable CSV roster importer card shared by Users and Members screens.

import { useState } from "react";

import { problemText } from "../api/problem";
import type { components } from "../api/schema";
import { Button } from "./Button";
import { Card } from "./Card";

type RosterLine = components["schemas"]["RosterLine"];

export function CsvRosterImporter({
  label = "Roster CSV — username, name, email, student number, group",
  placeholder = "s2201, Mariam Adel, mariam@uni.edu, 2201, CS-A",
  onImport,
  onDone,
}: {
  label?: string;
  placeholder?: string;
  onImport: (csv: string) => Promise<{ data?: RosterLine[] | null; error?: unknown }>;
  onDone: () => void;
}) {
  const [csv, setCsv] = useState("");
  const [result, setResult] = useState<RosterLine[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = async (): Promise<void> => {
    setBusy(true);
    setError("");
    try {
      const { data, error: e } = await onImport(csv);
      if (e) {
        setError(problemText(e));
        return;
      }
      setResult(data ?? []);
    } catch (e) {
      setError(problemText(e, "Could not import roster CSV."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <div className="col" style={{ padding: 16, gap: 12, maxWidth: 560 }}>
        <label className="col" style={{ gap: 4 }}>
          <span className="s13 t2">{label}</span>
          <textarea
            className="in mono"
            rows={5}
            value={csv}
            onChange={(e) => setCsv(e.target.value)}
            placeholder={placeholder}
          />
        </label>
        {error && <p className="s13 status-error" role="alert">{error}</p>}
        <div className="row" style={{ gap: 8 }}>
          <Button variant="p" disabled={busy || !csv.trim()} onClick={() => void submit()}>
            {busy ? "Importing…" : "Import"}
          </Button>
          {result && <Button onClick={onDone}>Done</Button>}
        </div>
        {result && (
          <div className="col hl">
            {result.map((r, i) => (
              <div key={`${r.username}-${i}`} className="s13" style={{ padding: "6px 0" }}>
                <span className="b">{r.username}</span>{" — "}
                {r.error ? <span className="status-error">{r.error}</span> : <span className="mono">{r.password}</span>}
              </div>
            ))}
          </div>
        )}
      </div>
    </Card>
  );
}
