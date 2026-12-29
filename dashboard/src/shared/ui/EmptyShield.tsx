// Theme-aware shield illustration for empty states (design.zip/design/icons/empty-state-shield.svg).

import type { ReactNode } from "react";

export function EmptyShield({
  title,
  description,
  actions,
}: {
  title: string;
  description: string;
  actions?: ReactNode;
}) {
  return (
    <div className="empty">
      <svg viewBox="0 0 280 230" width="210" height="172" fill="none" strokeWidth="5" strokeLinecap="round" aria-hidden="true">
        <ellipse className="soft" cx="140" cy="210" rx="120" ry="12" />
        <path className="soft line" strokeLinejoin="round" d="M140 4 219 35v64c0 45-25 74-79 93-54-19-79-48-79-93V35Z" />
        <circle className="disc line" cx="130" cy="90" r="37" />
        <path className="line" strokeLinejoin="round" d="m113 91 13 13 23-27M157 117l31 31" />
        <path className="line faint" d="M20 47v22M9 58h22M263 104v20M253 114h20" />
      </svg>
      <h2>{title}</h2>
      <p className="cap">{description}</p>
      {actions && <div className="row" style={{ gap: 8, justifyContent: "center", flexWrap: "wrap" }}>{actions}</div>}
    </div>
  );
}
