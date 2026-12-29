// Chronological filmstrip of authenticated browser screenshots with metadata & dialog lightbox.

import { memo, useEffect, useState } from "react";

import { client } from "../../../shared/api/client";
import { ScreenshotLightbox, type LightboxShot } from "../ArtifactImage";

const FilmstripFrame = memo(function FilmstripFrame({
  sessionId,
  shot,
  active,
  onOpen,
}: {
  sessionId: string;
  shot: LightboxShot;
  active: boolean;
  onOpen: (src: string, trigger: HTMLButtonElement) => void;
}) {
  const [src, setSrc] = useState("");
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let alive = true;
    let created = "";
    void client.GET("/api/agent/sessions/{session_id}/artifacts/{sha}", {
      params: { path: { session_id: sessionId, sha: shot.sha } },
      parseAs: "blob",
    }).then(({ data, error }) => {
      if (!alive) return;
      if (error || !(data instanceof Blob)) {
        setFailed(true);
        return;
      }
      created = URL.createObjectURL(data);
      setSrc(created);
    }).catch(() => {
      if (alive) setFailed(true);
    });
    return () => {
      alive = false;
      if (created) URL.revokeObjectURL(created);
    };
  }, [sessionId, shot.sha]);

  const title = shot.label || shot.subkind || "Browser screenshot";
  const meta = [shot.subkind, shot.origin, shot.capturedAt].filter(Boolean).join(" · ");

  return (
    <button
      type="button"
      className={`devtools-frame${active ? " on" : ""}`}
      aria-label={`Open ${title}${shot.capturedAt ? ` (${shot.capturedAt})` : ""}`}
      title={meta || title}
      onClick={(e) => onOpen(src, e.currentTarget)}
    >
      {failed ? (
        <div className="s12 t3 devtools-frame-empty">Unavailable</div>
      ) : src ? (
        <img src={src} alt={title} loading="lazy" />
      ) : (
        <div className="s12 t3 devtools-frame-empty">Loading…</div>
      )}
      <div className="devtools-shot-meta col">
        <span className="mono s12 el">{shot.subkind || title}</span>
        {shot.origin && <span className="s12 t3 el">{shot.origin}</span>}
        {shot.capturedAt && <span className="s12 t3 mono el">{shot.capturedAt}</span>}
      </div>
    </button>
  );
});

export function ShotsFilmstrip({
  sessionId,
  shots,
}: {
  sessionId: string;
  shots: LightboxShot[];
}) {
  const [openState, setOpenState] = useState<{
    idx: number;
    initialSha: string;
    initialSrc: string;
    trigger: HTMLButtonElement | null;
  } | null>(null);

  if (shots.length === 0) return null;

  return (
    <div className="devtools-filmstrip" role="region" aria-label="Captured screenshots filmstrip">
      {shots.map((shot, idx) => (
        <FilmstripFrame
          key={shot.sha}
          sessionId={sessionId}
          shot={shot}
          active={openState?.idx === idx}
          onOpen={(src, trigger) => setOpenState({ idx, initialSha: shot.sha, initialSrc: src, trigger })}
        />
      ))}
      {openState !== null && (
        <ScreenshotLightbox
          open
          sessionId={sessionId}
          shots={shots}
          index={openState.idx}
          initialSha={openState.initialSha}
          initialSrc={openState.initialSrc}
          onIndexChange={(next) => setOpenState((prev) => (prev ? { ...prev, idx: next } : prev))}
          onClose={() => {
            const trigger = openState.trigger;
            setOpenState(null);
            if (trigger) {
              queueMicrotask(() => {
                if (trigger.isConnected) trigger.focus({ preventScroll: true });
              });
            }
          }}
        />
      )}
    </div>
  );
}
