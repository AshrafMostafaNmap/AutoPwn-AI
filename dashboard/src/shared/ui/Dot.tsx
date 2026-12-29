// Status dot: run (green, pulsing), wait (amber), idle (grey).

export function Dot({ state }: { state?: "run" | "wait" | "" }) {
  const label = state === "run" ? "Running" : state === "wait" ? "Waiting" : "Idle";
  return <span className={`dot${state ? ` ${state}` : ""}`} role="img" aria-label={label} />;
}
