// Authenticated browser screenshot preview card + accessible native <dialog>.showModal() lightbox.
// Fetches image blobs via `client.GET(..., { parseAs: "blob" })` so Bearer tokens never enter URLs.

import { memo, useCallback, useEffect, useRef, useState } from "react";

import { client } from "../../shared/api/client";
import { downloadBlob } from "../../shared/lib/useDownload";
import { Icon, PATHS } from "../../shared/ui/Icon";
import { ICONS_EXTRA } from "../../shared/ui/icons";

export interface LightboxShot {
  sha: string;
  label: string;
  url?: string;
  origin?: string;
  subkind?: string;
  capturedAt?: string;
}

function extForMime(mime: string): string {
  if (mime === "image/jpeg") return ".jpg";
  if (mime === "image/webp") return ".webp";
  return ".png";
}

export function ScreenshotLightbox({
  open,
  sessionId,
  shots,
  index,
  initialSha,
  initialSrc,
  onIndexChange,
  onClose,
}: {
  open: boolean;
  sessionId: string;
  shots: LightboxShot[];
  index: number;
  initialSha?: string;
  initialSrc?: string;
  onIndexChange: (next: number) => void;
  onClose: () => void;
}) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const openerRef = useRef<HTMLElement | null>(null);
  const [zoomed, setZoomed] = useState(false);
  const [copiedUrl, setCopiedUrl] = useState(false);
  const [loaded, setLoaded] = useState<{ sha: string; src: string; failed: boolean } | null>(null);
  const copyTimerRef = useRef<number | undefined>(undefined);

  useEffect(() => () => {
    if (copyTimerRef.current !== undefined) window.clearTimeout(copyTimerRef.current);
  }, []);

  const safeIndex = shots.length > 0 ? ((index % shots.length) + shots.length) % shots.length : 0;
  const current = shots[safeIndex] ?? null;

  useEffect(() => {
    const dialog = dialogRef.current;
    if (open) {
      if (!dialog) return;
      const active = document.activeElement;
      if (!openerRef.current && active instanceof HTMLElement && !dialog.contains(active)) {
        openerRef.current = active;
      }
      if (!dialog.open) {
        if (typeof dialog.showModal === "function") dialog.showModal();
        else dialog.setAttribute("open", "");
      }
      return;
    }
    if (dialog && (dialog.open || dialog.hasAttribute("open"))) {
      if (typeof dialog.close === "function") dialog.close();
      else dialog.removeAttribute("open");
    }
    if (openerRef.current) {
      const target = openerRef.current;
      openerRef.current = null;
      target.focus({ preventScroll: true });
    }
  }, [open]);

  useEffect(() => () => {
    const dialog = dialogRef.current;
    if (dialog && (dialog.open || dialog.hasAttribute("open"))) {
      if (typeof dialog.close === "function") dialog.close();
      else dialog.removeAttribute("open");
    }
    const target = openerRef.current;
    openerRef.current = null;
    if (target) {
      target.focus({ preventScroll: true });
      queueMicrotask(() => {
        if (target.isConnected) target.focus({ preventScroll: true });
      });
    }
  }, []);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    const onBackdropClick = (e: MouseEvent): void => {
      if (e.target === dialog) onClose();
    };
    dialog.addEventListener("click", onBackdropClick);
    return () => dialog.removeEventListener("click", onBackdropClick);
  }, [onClose]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent): void => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      } else if (e.key === "ArrowRight" && shots.length > 1) {
        e.preventDefault();
        setZoomed(false);
        onIndexChange((safeIndex + 1) % shots.length);
      } else if (e.key === "ArrowLeft" && shots.length > 1) {
        e.preventDefault();
        setZoomed(false);
        onIndexChange((safeIndex - 1 + shots.length) % shots.length);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, safeIndex, shots.length, onIndexChange, onClose]);

  const activeSha = current?.sha ?? "";
  const reuseInitial = !!initialSrc && !!initialSha && initialSha === activeSha;

  useEffect(() => {
    if (!open || !activeSha || reuseInitial) return;
    let alive = true;
    let created = "";
    void client.GET("/api/agent/sessions/{session_id}/artifacts/{sha}", {
      params: { path: { session_id: sessionId, sha: activeSha } },
      parseAs: "blob",
    }).then(({ data, error }) => {
      if (!alive) return;
      if (error || !(data instanceof Blob)) {
        setLoaded({ sha: activeSha, src: "", failed: true });
        return;
      }
      created = URL.createObjectURL(data);
      setLoaded({ sha: activeSha, src: created, failed: false });
    }).catch(() => {
      if (alive) setLoaded({ sha: activeSha, src: "", failed: true });
    });
    return () => {
      alive = false;
      if (created) URL.revokeObjectURL(created);
    };
  }, [open, sessionId, activeSha, reuseInitial]);

  const handleDownload = useCallback(async (): Promise<void> => {
    if (!current) return;
    const { data, error } = await client.GET("/api/agent/sessions/{session_id}/artifacts/{sha}", {
      params: { path: { session_id: sessionId, sha: current.sha }, query: { download: true } },
      parseAs: "blob",
    }).catch(() => ({ data: undefined, error: true }));
    if (error || !(data instanceof Blob)) return;
    downloadBlob(data, `artifact-${current.sha.slice(0, 12)}${extForMime(data.type)}`);
  }, [current, sessionId]);

  const activeUrl = current?.url || current?.origin || "";

  const copyShotUrl = (): void => {
    if (!activeUrl) return;
    void navigator.clipboard?.writeText(activeUrl).then(() => {
      setCopiedUrl(true);
      if (copyTimerRef.current !== undefined) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => {
        copyTimerRef.current = undefined;
        setCopiedUrl(false);
      }, 1500);
    }).catch(() => undefined);
  };

  if (!open || !current) return null;

  const displaySrc = reuseInitial
    ? initialSrc ?? ""
    : loaded?.sha === activeSha
      ? loaded.src
      : "";
  const failed = !reuseInitial && loaded?.sha === activeSha && loaded.failed;

  return (
    <dialog
      ref={dialogRef}
      className="lightbox-dialog"
      aria-modal="true"
      aria-label={current.label}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      <div className="lightbox-in col">
        <div className="row lightbox-head">
          <span className="mono b s13">{current.label}</span>
          {(current.url || current.origin) && (
            <span className="mono s12 t3 el sp">{current.url || current.origin}</span>
          )}
          {!current.url && !current.origin && <span className="sp" />}
          {shots.length > 1 && (
            <div className="row" style={{ gap: 4 }}>
              <button
                type="button"
                className="ib"
                aria-label="Previous screenshot"
                onClick={() => { setZoomed(false); onIndexChange((safeIndex - 1 + shots.length) % shots.length); }}
              >
                <Icon path={ICONS_EXTRA.left} size={16} />
              </button>
              <span className="s12 mono num t2">{safeIndex + 1} / {shots.length}</span>
              <button
                type="button"
                className="ib"
                aria-label="Next screenshot"
                onClick={() => { setZoomed(false); onIndexChange((safeIndex + 1) % shots.length); }}
              >
                <Icon path={PATHS.right} size={16} />
              </button>
            </div>
          )}
          <button
            type="button"
            className="btn g s12"
            onClick={() => setZoomed((z) => !z)}
          >
            {zoomed ? "Fit to screen" : "Zoom in"}
          </button>
          {activeUrl && (
            <button
              type="button"
              className="btn g s12"
              onClick={copyShotUrl}
              aria-label={copiedUrl ? "Copied URL" : "Copy URL"}
            >
              {copiedUrl ? "Copied" : "Copy URL"}
            </button>
          )}
          <button
            type="button"
            className="btn g s12"
            onClick={() => { void handleDownload(); }}
          >
            Download
          </button>
          <button type="button" className="ib" aria-label="Close screenshot" onClick={onClose}>
            <Icon path={ICONS_EXTRA.x} />
          </button>
        </div>
        <div className="scroll lightbox-body">
          {failed ? (
            <p className="s13 t3">Screenshot unavailable.</p>
          ) : !displaySrc ? (
            <div className="s13 t3" role="status">Loading screenshot…</div>
          ) : (
            <button
              type="button"
              className={`lightbox-zoom-btn${zoomed ? " zoomed" : ""}`}
              aria-label={zoomed ? "Reset screenshot zoom" : "Toggle screenshot zoom"}
              onClick={() => setZoomed((z) => !z)}
            >
              <img className={`lightbox-img${zoomed ? " zoomed" : ""}`} src={displaySrc} alt={current.label} />
            </button>
          )}
        </div>
      </div>
    </dialog>
  );
}

export const ArtifactImage = memo(function ArtifactImage({
  sessionId,
  sha,
  label,
  url,
  compact = false,
  shots,
}: {
  sessionId: string;
  sha: string;
  label?: string;
  url?: string;
  compact?: boolean;
  shots?: LightboxShot[];
}) {
  const reqKey = `${sessionId}:${sha}`;
  const [loaded, setLoaded] = useState<{ key: string; src: string; failed: boolean } | null>(null);
  const [openIdx, setOpenIdx] = useState<number | null>(null);

  useEffect(() => {
    let alive = true;
    let created = "";
    void client.GET("/api/agent/sessions/{session_id}/artifacts/{sha}", {
      params: { path: { session_id: sessionId, sha } },
      parseAs: "blob",
    }).then(({ data, error }) => {
      if (!alive) return;
      if (error || !(data instanceof Blob)) {
        setLoaded({ key: reqKey, src: "", failed: true });
        return;
      }
      created = URL.createObjectURL(data);
      setLoaded({ key: reqKey, src: created, failed: false });
    }).catch(() => {
      if (alive) setLoaded({ key: reqKey, src: "", failed: true });
    });
    return () => {
      alive = false;
      if (created) URL.revokeObjectURL(created);
    };
  }, [reqKey, sessionId, sha]);

  const src = loaded?.key === reqKey ? loaded.src : "";
  const failed = loaded?.key === reqKey && loaded.failed;

  const title = label || "Browser screenshot";
  const allShots: LightboxShot[] = shots && shots.length > 0 ? shots : [{ sha, label: title, url }];
  const foundIdx = allShots.findIndex((s) => s.sha === sha);
  const startIdx = foundIdx >= 0 ? foundIdx : 0;

  if (failed) return <p className="s12 t3">Screenshot unavailable.</p>;
  if (!src) return <div className="shot-skel s12 t3" role="status">Loading screenshot…</div>;

  return (
    <>
      <button
        type="button"
        className={`shot-card${compact ? " sm" : ""}`}
        onClick={() => setOpenIdx(startIdx)}
        aria-label={`Open ${title} screenshot`}
      >
        <img className="shot-img" src={src} alt={title} loading="lazy" />
        <span className="shot-cap row s12 t3">
          <span className="mono b t2">{title}</span>
          {url && <span className="mono el sp">{url}</span>}
          {!url && <span className="sp" />}
          <span className="shot-expand row s12">
            <span>Expand</span>
            <Icon path={PATHS.right} size={13} />
          </span>
        </span>
      </button>
      {openIdx !== null && (
        <ScreenshotLightbox
          open
          sessionId={sessionId}
          shots={allShots}
          index={openIdx}
          initialSha={sha}
          initialSrc={src}
          onIndexChange={setOpenIdx}
          onClose={() => setOpenIdx(null)}
        />
      )}
    </>
  );
});
