// Route guards. UX only — the API enforces RBAC on every call; this just hides what a role can't use.

import type { ReactNode } from "react";
import { Navigate, useLocation } from "react-router-dom";

import type { Role } from "../shared/api/client";
import { useAuth } from "./AuthProvider";
import { useLabs } from "./LabProvider";
import { allowedKeys, canChat, effectiveRole, isNavKeyPermitted, navGroupsFor } from "./nav";
import { useMyPermissions, type MyPermissions } from "./permissions";

export function canChatWithPermissions(role: Role, permissions?: MyPermissions | null): boolean {
  const cap = permissions?.effective["agent.chat"];
  if (typeof cap === "string") return cap !== "none";
  return canChat(role);
}

// The landing route for a role: chat for those who can, else the first permitted nav item (never loops).
export function homePath(role: Role, permissions?: MyPermissions | null): string {
  if (canChatWithPermissions(role, permissions)) return "/chat";
  const first = navGroupsFor(role, permissions).flatMap((g) => g.items)[0];
  return first ? `/${first}` : "/profile";
}

export function canReach(role: Role, key: string, permissions?: MyPermissions | null): boolean {
  if (!allowedKeys(role).has(key)) return false;
  return isNavKeyPermitted(key, permissions);
}

export function RequireAuth({ children }: { children: ReactNode }) {
  const { me, booting } = useAuth();
  const loc = useLocation();
  if (booting) return <div className="page" aria-busy="true" />;
  if (!me) return <Navigate to="/login" replace state={{ from: loc.pathname }} />;
  // A temporary password must be changed before anything else (F7).
  if (me.must_change && loc.pathname !== "/change-password") return <Navigate to="/change-password" replace />;
  return <>{children}</>;
}

// Guard a page keyed by a nav item (e.g. "models"). Uses labRole + /api/me/permissions.
export function RequireKey({ navKey, children }: { navKey: string; children: ReactNode }) {
  const { me, booting } = useAuth();
  const { current } = useLabs();
  const perms = useMyPermissions(me?.id, current?.id);
  if (booting) return <div className="page" aria-busy="true" />;
  if (!me) return <Navigate to="/login" replace />;
  const role = perms?.effective_role ?? effectiveRole(me.role, current?.role);
  if (!canReach(role, navKey, perms)) return <Navigate to={homePath(role, perms)} replace />;
  return <>{children}</>;
}
