// Lightweight shimmer loading placeholder matching components.css (.skel).

export function Skeleton({
  lines = 3,
  variant = "line",
  label = "Loading…",
}: {
  lines?: number;
  variant?: "line" | "card";
  label?: string;
}) {
  const cls = variant === "card" ? "skel skel-card" : "skel skel-line";
  return (
    <div className="col" style={{ gap: 10 }} role="status" aria-busy="true" aria-label={label}>
      {Array.from({ length: lines }, (_, i) => (
        <span key={i} className={cls} aria-hidden="true" />
      ))}
    </div>
  );
}
