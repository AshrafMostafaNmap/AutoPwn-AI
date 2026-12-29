import type { ReactNode } from "react";

export function Spinner({ children }: { children: ReactNode }) {
  return <span className="sh">{children}</span>;
}
