// Fetches GET /api/me/permissions?lab_id= with safe fallback when unmocked in isolated tests.

import { useEffect, useState } from "react";

import { cachedFetch } from "../shared/api/cache";
import { client } from "../shared/api/client";
import type { components } from "../shared/api/schema";

export type MyPermissions = components["schemas"]["MyPermissionsOut"];

function isMyPermissions(value: unknown): value is MyPermissions {
  if (!value || typeof value !== "object") return false;
  const obj = value as Record<string, unknown>;
  return typeof obj.effective_role === "string"
    && !!obj.effective
    && typeof obj.effective === "object"
    && !Array.isArray(obj.effective);
}

export function useMyPermissions(userId: string | null | undefined, labId: string | null | undefined): MyPermissions | null {
  const scopeKey = `${userId ?? ""}:${labId ?? ""}`;
  const [state, setState] = useState<{ key: string; value: MyPermissions } | null>(null);

  useEffect(() => {
    if (!userId) return;
    let alive = true;
    void cachedFetch(
      `me:perms:${scopeKey}`,
      () => client.GET("/api/me/permissions", {
        params: { query: labId ? { lab_id: labId } : undefined },
      }).then(({ data }) => (isMyPermissions(data) ? data : undefined)),
      10_000,
    )
      .then((data) => {
        if (!alive || !data) return;
        setState({ key: scopeKey, value: data });
      })
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, [userId, labId, scopeKey]);

  return userId && state?.key === scopeKey ? state.value : null;
}
