// Severity label with pill tint matching design.zip + compact 4-bar indicator.

import { bandLevel } from "../lib/format";

export function Sev({ band }: { band: string }) {
  const level = bandLevel(band);
  const label = band ? band[0]!.toUpperCase() + band.slice(1) : "";
  return (
    <span className={`sv sev s-${band || "info"}`}>
      <span className={`lv ${level}`.trim()} aria-hidden="true"><i /><i /><i /><i /></span>
      {label}
    </span>
  );
}
