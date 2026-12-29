// The labs the signed-in user can open, and which one is current (lab-scoped pages read this).

import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";

import { clearApiCache } from "../shared/api/cache";
import { api, client } from "../shared/api/client";
import type { components } from "../shared/api/schema";
import { readStorage, removeStorage, writeStorage } from "../shared/lib/storage";
import { useAuth } from "./AuthProvider";

export type Lab = components["schemas"]["Lab"];
const KEY = "autopwn.lab";

interface LabCtx {
  labs: Lab[];
  labId: string | null;
  current: Lab | null;
  setLabId: (id: string) => void;
  refresh: () => Promise<void>;
}

const Ctx = createContext<LabCtx | null>(null);

export function LabProvider({ children }: { children: ReactNode }) {
  const { me } = useAuth();
  const [labs, setLabs] = useState<Lab[]>([]);
  const [labId, setId] = useState<string | null>(null);

  useEffect(() => {
    return api.onSignedOut(() => {
      clearApiCache();
      setLabs([]);
      setId(null);
      removeStorage(KEY);
    });
  }, []);

  useEffect(() => {
    if (!me) return;
    let live = true;
    client.GET("/api/labs").then(({ data }) => {
      if (!live || !Array.isArray(data)) return;
      setLabs(data);
      const saved = readStorage(KEY);
      const pick = data.find((l) => l.id === saved) ?? data[0];
      setId((cur) => (cur && data.some((l) => l.id === cur) ? cur : pick ? pick.id : null));
    }).catch(() => undefined);
    return () => {
      live = false;
    };
  }, [me]);

  const setLabId = (id: string): void => {
    clearApiCache();
    setId(id);
    writeStorage(KEY, id);
  };

  // Reload the list after a lab is created, deleted, or just joined (G92), keeping the current pick.
  const refresh = useCallback(
    (): Promise<void> => client.GET("/api/labs").then(({ data }) => { if (Array.isArray(data)) setLabs(data); }),
    [],
  );

  const visibleLabs = me ? labs : [];
  const current = visibleLabs.find((l) => l.id === labId) ?? null;
  return <Ctx value={{ labs: visibleLabs, labId: current?.id ?? null, current, setLabId, refresh }}>{children}</Ctx>;
}

export function useLabs(): LabCtx {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useLabs outside LabProvider");
  return ctx;
}
