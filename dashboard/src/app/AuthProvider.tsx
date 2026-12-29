// Sign-in state. The access token stays in api (memory only); this exposes who is signed in,
// restores the session on reload via the refresh cookie, and reacts to a forced sign-out.

import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

import { clearApiCache } from "../shared/api/cache";
import { api, client, type Me } from "../shared/api/client";

interface AuthCtx {
  me: Me | null;
  booting: boolean;
  signIn: (username: string, password: string) => Promise<Me>;
  signOut: () => Promise<void>;
  reloadMe: () => Promise<void>;
}

const Ctx = createContext<AuthCtx | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [booting, setBooting] = useState(true);

  useEffect(() => {
    let live = true;
    api.boot().then((who) => { if (live) setMe(who); }).finally(() => { if (live) setBooting(false); });
    const off = api.onSignedOut(() => { clearApiCache(); setMe(null); });
    return () => {
      live = false;
      off();
    };
  }, []);

  const signIn = async (username: string, password: string): Promise<Me> => {
    clearApiCache();
    const who = await api.login(username, password);
    setMe(who);
    return who;
  };
  const signOut = async (): Promise<void> => {
    clearApiCache();
    await api.logout();
    setMe(null);
  };
  const reloadMe = async (): Promise<void> => {
    const { data } = await client.GET("/api/me");
    if (data) setMe(data);
  };

  return <Ctx value={{ me, booting, signIn, signOut, reloadMe }}>{children}</Ctx>;
}

export function useAuth(): AuthCtx {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useAuth outside AuthProvider");
  return ctx;
}
