// Lightweight bottom-right toast notifications (design.zip). Auto-dismisses after 5 seconds.

import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";

import { useExit } from "./motion";

interface ToastItem {
  id: number;
  message: string;
}

interface ToastCtx {
  push: (message: string) => void;
}

const Ctx = createContext<ToastCtx>({ push: () => undefined });

function ToastRow({ item, onClose }: { item: ToastItem; onClose: (id: number) => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useExit(true, ref, { opacity: 0, translate: "24px 0" });

  useEffect(() => {
    const t = window.setTimeout(() => onClose(item.id), 5000);
    return () => window.clearTimeout(t);
  }, [item.id, onClose]);

  return (
    <div ref={ref} className="toast panel row">
      <span className="sp s13">{item.message}</span>
      <button type="button" className="toast-x" aria-label="Dismiss notification" onClick={() => onClose(item.id)}>✕</button>
    </div>
  );
}

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const seq = useRef(0);

  const dismiss = useCallback((id: number): void => {
    setItems((cur) => cur.filter((x) => x.id !== id));
  }, []);

  const push = useCallback((message: string): void => {
    const id = (seq.current += 1);
    setItems((cur) => [...cur.slice(-3), { id, message }]);
  }, []);

  return (
    <Ctx value={{ push }}>
      {children}
      {items.length > 0 && (
        <div className="toasts" role="status" aria-live="polite">
          {items.map((item) => <ToastRow key={item.id} item={item} onClose={dismiss} />)}
        </div>
      )}
    </Ctx>
  );
}

export function useToast(): ToastCtx {
  return useContext(Ctx);
}
