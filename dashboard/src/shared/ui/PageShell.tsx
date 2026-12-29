import type { ReactNode } from "react";

export function PageShell({
  title,
  subtitle,
  actions,
  maxWidth,
  children,
}: {
  title?: string;
  subtitle?: ReactNode;
  actions?: ReactNode;
  maxWidth?: number;
  children: ReactNode;
}) {
  return (
    <div className="scroll sp">
      <div className="page" style={maxWidth ? { maxWidth } : undefined}>
        {(title || actions) && (
          <div className="row" style={{ alignItems: "flex-end", gap: 16, flexWrap: "wrap" }}>
            <div className="sp" style={{ minWidth: 0 }}>
              {title && <h1 className="ttl">{title}</h1>}
              {subtitle && <p className="cap s13" style={{ marginTop: 3 }}>{subtitle}</p>}
            </div>
            {actions && <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>{actions}</div>}
          </div>
        )}
        {children}
      </div>
    </div>
  );
}
