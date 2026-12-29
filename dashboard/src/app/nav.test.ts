import { describe, expect, it } from "vitest";

import * as navMod from "./nav";
import { allowedKeys, canChat, effectiveRole, NAV_GROUPS } from "./nav";

describe("nav (single NAV_GROUPS source)", () => {
  it("exposes NAV_GROUPS without duplicate NAV export and derives allowedKeys", () => {
    expect("NAV" in navMod).toBe(false);
    expect(allowedKeys("admin").has("requests")).toBe(true);
    expect(allowedKeys("admin").has("models")).toBe(true);
    expect(allowedKeys("viewer").has("models")).toBe(false);
    for (const group of NAV_GROUPS.supervisor) {
      for (const item of group.items) {
        expect(allowedKeys("supervisor").has(item)).toBe(true);
      }
    }
  });

  it("lets admins, supervisors, and students use the pentest agent by default role (G93)", () => {
    expect(canChat("admin")).toBe(true);
    expect(canChat("supervisor")).toBe(true);
    expect(canChat("student")).toBe(true);
    expect(canChat("viewer")).toBe(false);
  });

  it("prefers labRole over global role when present", () => {
    expect(effectiveRole("supervisor", "viewer")).toBe("viewer");
    expect(effectiveRole("admin", null)).toBe("admin");
  });
});
