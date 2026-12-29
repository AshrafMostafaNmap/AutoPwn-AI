import { describe, expect, it } from "vitest";

import type { MyPermissions } from "./permissions";
import { canChatWithPermissions, canReach, homePath } from "./guard";

const perms = (effective: Record<string, string>, effectiveRole: MyPermissions["effective_role"] = "admin"): MyPermissions => ({
  active: true,
  auto_approve_intrusive: false,
  autonomy_mode: "supervised",
  effective,
  effective_role: effectiveRole,
  lab_id: "lab-1",
  lab_locked: false,
  overrides: [],
  role: effectiveRole,
  sources: {},
  user_id: "u1",
  window_open: true,
});

describe("role guard (UX)", () => {
  it("lands each role somewhere it can use without redirect loops", () => {
    expect(homePath("student")).toBe("/chat");
    expect(homePath("student", perms({ "agent.chat": "none" }, "student"))).toBe("/mylabs");
    expect(homePath("supervisor")).toBe("/chat");
    expect(homePath("supervisor", perms({ "agent.chat": "none" }, "supervisor"))).toBe("/overview");
    expect(homePath("viewer")).toBe("/overview");
    expect(homePath("viewer", perms({ "results.read": "none" }, "viewer"))).toBe("/scans");
    expect(homePath("admin", perms({ "agent.chat": "all" }, "admin"))).toBe("/chat");
    expect(homePath("viewer", perms({
      "results.read": "none",
      "reports.read": "none",
      "alerts.read": "none",
      "audit.read": "none",
    }, "viewer"))).toBe("/scans");
  });

  it("gates pages by role and respects /api/me/permissions denials", () => {
    expect(canReach("student", "findings")).toBe(true);
    expect(canReach("student", "models")).toBe(false);
    expect(canReach("student", "users")).toBe(false);
    expect(canReach("admin", "users")).toBe(true);
    expect(canReach("admin", "system")).toBe(true);
    expect(canReach("supervisor", "members")).toBe(true);
    expect(canReach("supervisor", "system")).toBe(false);
    expect(canReach("viewer", "approvals")).toBe(true);
    expect(canReach("viewer", "members")).toBe(false);
    expect(canReach("admin", "requests")).toBe(true);
    expect(canReach("student", "requests")).toBe(false);
    expect(canReach("supervisor", "requests")).toBe(false);

    // Explicit permission override denials remove reachability
    expect(canReach("admin", "models", perms({ "models.manage": "none" }))).toBe(false);
    expect(canReach("supervisor", "audit", perms({ "audit.read": "none" }, "supervisor"))).toBe(false);
    expect(canChatWithPermissions("admin", perms({ "agent.chat": "all" }, "admin"))).toBe(true);
    expect(canChatWithPermissions("student", perms({ "agent.chat": "none" }, "student"))).toBe(false);
  });
});
