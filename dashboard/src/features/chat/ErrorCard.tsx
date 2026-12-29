// Accessible, collapsible error callout for chat banners and model-failure transcript entries.
// Never renders raw HTML; technical details stay collapsed behind a toggle with copy feedback.

import { useEffect, useRef, useState } from "react";

import { Button } from "../../shared/ui/Button";
import { Icon, PATHS } from "../../shared/ui/Icon";
import { ICONS_EXTRA } from "../../shared/ui/icons";
import { parseChatError } from "./errors";

export function ErrorCard({
  raw,
  defaultHeadline,
  compact = false,
  isModelFailure,
  onRetry,
  retryLabel = "Retry / Continue",
  retryBusy = false,
  onDismiss,
  repeatCount = 1,
}: {
  raw: string;
  defaultHeadline?: string;
  compact?: boolean;
  isModelFailure?: boolean;
  onRetry?: () => void;
  retryLabel?: string;
  retryBusy?: boolean;
  onDismiss?: () => void;
  repeatCount?: number;
}) {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | undefined>(undefined);

  useEffect(() => () => {
    if (timerRef.current !== undefined) window.clearTimeout(timerRef.current);
  }, []);

  const parsed = parseChatError(raw, { defaultHeadline, isModelFailure });

  const copyDetails = (): void => {
    if (!parsed.detail) return;
    void navigator.clipboard?.writeText(parsed.detail).then(() => {
      setCopied(true);
      if (timerRef.current !== undefined) window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(() => {
        timerRef.current = undefined;
        setCopied(false);
      }, 1500);
    }).catch(() => undefined);
  };

  return (
    <div
      className={`err-card rise${compact ? " compact" : ""}`}
      role={compact ? "status" : "alert"}
    >
      <div className="row err-card-head">
        <span className="err-card-ic" aria-hidden="true">
          <Icon path={ICONS_EXTRA.x} size={14} />
        </span>
        <span className="sb s13 err-card-title sp">{parsed.headline}</span>
        {repeatCount > 1 && (
          <span className="chip s12 mono num" aria-label={`Repeated ${repeatCount} times`}>×{repeatCount}</span>
        )}
        {onRetry && (
          <Button variant="p" type="button" disabled={retryBusy} onClick={onRetry}>
            {retryLabel}
          </Button>
        )}
        {onDismiss && (
          <button
            type="button"
            className="err-card-dismiss"
            aria-label="Dismiss error"
            onClick={onDismiss}
          >
            <Icon path={ICONS_EXTRA.x} size={14} />
          </button>
        )}
      </div>
      <p className="s13 t2 err-card-summary">{parsed.summary}</p>
      {parsed.hasTechnical && (
        <div className="err-card-tech col">
          <div className="row" style={{ gap: 6 }}>
            <button
              type="button"
              className="err-card-toggle s12"
              aria-expanded={open}
              onClick={() => setOpen((v) => !v)}
            >
              <span>{open ? "Hide technical details" : "Technical details"}</span>
              <span
                className="err-card-chev"
                style={{ transform: `rotate(${open ? 180 : 0}deg)` }}
                aria-hidden="true"
              >
                <Icon path={PATHS.down} size={13} />
              </span>
            </button>
            <span className="sp" />
            {open && (
              <button
                type="button"
                className="code-cp row s12"
                style={{ gap: 4 }}
                onClick={copyDetails}
                aria-label={copied ? "Copied error details" : "Copy error details"}
              >
                <Icon path={copied ? ICONS_EXTRA.check : ICONS_EXTRA.copy} size={12} />
                <span>{copied ? "Copied" : "Copy"}</span>
              </button>
            )}
          </div>
          {open && <pre className="raw mono err-card-pre">{parsed.detail}</pre>}
        </div>
      )}
    </div>
  );
}
