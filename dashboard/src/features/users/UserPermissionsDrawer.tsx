// Granular per-user permission override drawer (Q5 / G93 / Feature C).
// 3 tabs: Global overrides (with dedicated Tool Capabilities section), Per-lab access, Effective preview.

import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";

import { useLabs } from "../../app/LabProvider";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { Button } from "../../shared/ui/Button";
import { ConfirmDialog } from "../../shared/ui/ConfirmDialog";
import { Dropdown } from "../../shared/ui/Dropdown";
import { SidePanel } from "../../shared/ui/SidePanel";
import { Skeleton } from "../../shared/ui/Skeleton";

type Account = components["schemas"]["Account"];
type UserPermissionsOut = components["schemas"]["UserPermissionsOut"];
type DrawerTab = "global" | "labs" | "effective";

const PROTECTED_ACTIONS = new Set([
  "permissions.manage",
  "users.manage",
  "users.reset_staff",
  "models.manage",
]);

const READ_ONLY_ACTIONS = new Set([
  "results.read",
  "evidence.raw",
  "reports.read",
  "audit.read",
  "audit.verify",
  "alerts.read",
  "system.read",
  "llm.usage.read",
  "password.change_own",
]);

const PERMISSION_GROUPS: readonly { title: string; actions: readonly string[] }[] = [
  {
    title: "Tool Capabilities",
    actions: [
      "tools.recon",
      "tools.web_crawl",
      "tools.http_craft",
      "tools.browser_inspect",
      "tools.browser_interact",
      "tools.browser_eval",
      "tools.intrusive",
      "tools.findings_write",
    ],
  },
  {
    title: "Labs & Users",
    actions: [
      "users.manage",
      "users.create_student",
      "users.reset_staff",
      "users.reset_student",
      "permissions.manage",
      "labs.create",
      "labs.delete",
      "labs.configure",
      "lab.request",
      "lab.approve",
      "members.manage",
      "members.manage_staff",
    ],
  },
  {
    title: "Scanning & Findings",
    actions: [
      "assets.criticality",
      "scans.start",
      "scans.cancel",
      "schedules.manage",
      "approvals.decide",
      "results.read",
      "evidence.raw",
      "findings.set_status",
      "findings.remediation",
      "findings.defensive",
      "findings.retest",
      "findings.sign_off",
      "reports.create",
      "reports.read",
    ],
  },
  {
    title: "Agent, Models & Skills",
    actions: [
      "agent.chat",
      "agent.plan_approve",
      "models.manage",
      "models.choose",
      "llm.usage.read",
      "skills.manage_shared",
      "skills.manage_personal",
    ],
  },
  {
    title: "Security & Account",
    actions: [
      "tokens.manage",
      "audit.read",
      "audit.verify",
      "alerts.read",
      "alerts.ack",
      "system.read",
      "password.change_own",
    ],
  },
];

const SOURCE_LABELS: Record<string, string> = {
  admin: "admin",
  matrix: "role matrix",
  override_allow: "override_allow",
  override_deny: "override_deny",
  lab_permissions: "lab_permissions",
  lab_roe: "lab_roe",
  inactive: "inactive",
};

function overrideFor(perms: UserPermissionsOut, action: string): "inherit" | "allow" | "deny" {
  const row = perms.overrides.find((o) => o.action === action && o.active);
  if (!row) return "inherit";
  return row.effect;
}

export function UserPermissionsDrawer({ user, onClose }: { user: Account; onClose: () => void }) {
  const { labs, setLabId } = useLabs();
  const nav = useNavigate();
  const [tab, setTab] = useState<DrawerTab>("global");
  const [globalPerms, setGlobalPerms] = useState<UserPermissionsOut | null>(null);
  const [labPerms, setLabPerms] = useState<UserPermissionsOut | null>(null);
  const [selectedLab, setSelectedLab] = useState("");
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [pendingOverride, setPendingOverride] = useState<{ action: string; next: "allow" | "deny" } | null>(null);
  const [error, setError] = useState("");
  const [labError, setLabError] = useState("");

  const loadLabPreview = useCallback((labId: string): void => {
    if (!labId) {
      setLabPerms(null);
      setLabError("");
      return;
    }
    setLabError("");
    void client.GET("/api/users/{user_id}/permissions", {
      params: { path: { user_id: user.id }, query: { lab_id: labId } },
    }).then(({ data, error: e }) => {
      if (e) {
        setLabPerms(null);
        setLabError(problemText(e, "User is not a member of this lab or access failed."));
      } else if (data) {
        setLabPerms(data);
      }
    }).catch((e: unknown) => {
      setLabPerms(null);
      setLabError(problemText(e, "Could not load lab permission preview."));
    });
  }, [user.id]);

  useEffect(() => {
    let alive = true;
    const controller = new AbortController();
    void client.GET("/api/users/{user_id}/permissions", {
      params: { path: { user_id: user.id } },
      signal: controller.signal,
    }).then(({ data, error: e }) => {
      if (!alive || controller.signal.aborted) return;
      if (e) setError(problemText(e, "Could not load user permissions."));
      else if (data) { setError(""); setGlobalPerms(data); }
    }).catch((e: unknown) => {
      if (!alive || controller.signal.aborted) return;
      setError(problemText(e, "Could not load user permissions."));
    });
    return () => {
      alive = false;
      controller.abort();
    };
  }, [user.id]);

  const pickLab = (labId: string): void => {
    setSelectedLab(labId);
    loadLabPreview(labId);
  };

  const applyOverride = async (action: string, next: "inherit" | "allow" | "deny"): Promise<void> => {
    setBusyAction(action);
    setError("");
    try {
      const res = next === "inherit"
        ? await client.DELETE("/api/users/{user_id}/permissions/{action}", {
            params: { path: { user_id: user.id, action } },
          })
        : await client.PUT("/api/users/{user_id}/permissions/{action}", {
            params: { path: { user_id: user.id, action } },
            body: { effect: next, reason: "" },
          });
      if (res.error) {
        setError(problemText(res.error));
        return;
      }
      if (res.data) setGlobalPerms(res.data);
      if (selectedLab) loadLabPreview(selectedLab);
    } catch (e) {
      setError(problemText(e, "Could not update permission override."));
    } finally {
      setBusyAction(null);
      setPendingOverride(null);
    }
  };

  const requestOverride = (action: string, next: "inherit" | "allow" | "deny"): void => {
    if (next === "inherit") {
      void applyOverride(action, "inherit");
      return;
    }
    setPendingOverride({ action, next });
  };

  const isAdmin = user.role === "admin";
  const isViewer = user.role === "viewer";
  const preview = selectedLab && labPerms ? labPerms : globalPerms;
  const labOptions = [
    ["", "Global (no lab)"] as const,
    ...labs.map((l) => [l.id, l.name] as const),
  ];

  const jumpToLabPage = (path: "/members" | "/scope"): void => {
    if (!selectedLab) return;
    setLabId(selectedLab);
    onClose();
    nav(path);
  };

  return (
    <SidePanel
      label={`Permissions for ${user.username}`}
      onClose={onClose}
      header={
        <div className="col min-0">
          <span className="sb el">{user.display_name || user.username}</span>
          <span className="s12 cap el">@{user.username} · {user.role}</span>
        </div>
      }
    >
      <div className="tabs" role="tablist" aria-label="Permission sections">
        <button type="button" role="tab" aria-selected={tab === "global"}
          className={`tab${tab === "global" ? " on" : ""}`} onClick={() => setTab("global")}>
          Global overrides
        </button>
        <button type="button" role="tab" aria-selected={tab === "labs"}
          className={`tab${tab === "labs" ? " on" : ""}`} onClick={() => setTab("labs")}>
          Per-lab access
        </button>
        <button type="button" role="tab" aria-selected={tab === "effective"}
          className={`tab${tab === "effective" ? " on" : ""}`} onClick={() => setTab("effective")}>
          Effective preview
        </button>
      </div>

      {isAdmin && (
        <p className="perm-locked-note">
          Admin accounts hold unconditional superuser permissions and cannot be overridden.
        </p>
      )}
      {isViewer && (
        <p className="perm-locked-note">
          Viewer accounts are strictly read-only. Mutating Allow overrides (including all tool capabilities) are locked.
        </p>
      )}
      {error && <p className="s13 status-error" role="alert">{error}</p>}

      {!globalPerms ? (
        !error && <Skeleton lines={5} label="Loading permissions…" />
      ) : tab === "global" ? (
        <div className="perms-grid">
          {PERMISSION_GROUPS.map((group) => (
            <section key={group.title} className="col">
              <h3 className="perms-cat">{group.title}</h3>
              {group.actions.map((action) => {
                const state = overrideFor(globalPerms, action);
                const isProtected = PROTECTED_ACTIONS.has(action);
                const mutatingLocked = isViewer && !READ_ONLY_ACTIONS.has(action);
                const disableRow = isAdmin || busyAction === action;
                const disableAllow = disableRow || isProtected || mutatingLocked;
                const effectiveVal = globalPerms.effective[action] ?? "none";
                const src = globalPerms.sources[action] ?? "matrix";
                return (
                  <div key={action} className="perms-row" data-testid={`perm-row-${action}`}>
                    <div className="col min-0 gap-1">
                      <span className="mono s12 b el">{action}</span>
                      <span className="perms-meta s12 cap">
                        <span>{effectiveVal}</span>
                        <span>· {SOURCE_LABELS[src] ?? src}</span>
                        {isProtected && <span className="chip">protected</span>}
                        {mutatingLocked && <span className="chip">read-only</span>}
                      </span>
                    </div>
                    <div className="perms-tri" role="group" aria-label={`Override ${action}`}>
                      <button type="button" className={`tab${state === "inherit" ? " on" : ""}`}
                        aria-pressed={state === "inherit"} disabled={disableRow}
                        onClick={() => requestOverride(action, "inherit")}>
                        Inherit
                      </button>
                      <button type="button" className={`tab${state === "allow" ? " on" : ""}`}
                        aria-pressed={state === "allow"} disabled={disableAllow}
                        title={isProtected ? "Protected action cannot be granted via override" : mutatingLocked ? "Viewer accounts are strictly read-only" : undefined}
                        onClick={() => requestOverride(action, "allow")}>
                        Allow
                      </button>
                      <button type="button" className={`tab${state === "deny" ? " on" : ""}`}
                        aria-pressed={state === "deny"} disabled={disableRow}
                        onClick={() => requestOverride(action, "deny")}>
                        Deny
                      </button>
                    </div>
                  </div>
                );
              })}
            </section>
          ))}
        </div>
      ) : tab === "labs" ? (
        <div className="stack-md">
          <Dropdown
            label="Select lab"
            ariaLabel="Inspect lab"
            value={selectedLab}
            options={labOptions}
            onChange={pickLab}
          />
          {labError && <p className="s13 status-error" role="alert">{labError}</p>}
          {selectedLab && labPerms ? (
            <div className="card p-card-sm stack-sm">
              <div className="kv kv-wide">
                <span>Effective role</span><span className="b">{labPerms.effective_role}</span>
                <span>Lab locked</span><span>{labPerms.lab_locked ? "Yes" : "No"}</span>
                <span>Window open</span><span>{labPerms.window_open ? "Open" : "Closed"}</span>
                <span>Autonomy mode</span><span>{labPerms.autonomy_mode === "cyber_range_auto" ? "Cyber-Range Autonomous" : "Supervised"}</span>
                <span>Auto-approve intrusive</span><span>{labPerms.auto_approve_intrusive ? "Enabled" : "Off"}</span>
              </div>
              <div className="row wrap gap-2 pt-1">
                <Button onClick={() => jumpToLabPage("/members")}>Open lab members</Button>
                <Button variant="g" onClick={() => jumpToLabPage("/scope")}>Open scope &amp; rules</Button>
              </div>
            </div>
          ) : (
            <p className="s13 cap">Pick a lab above to inspect role ceilings, lock state, autonomy mode, and jump to per-lab member slices.</p>
          )}
        </div>
      ) : (
        <div className="stack-md">
          <Dropdown
            label="Preview lab"
            ariaLabel="Preview lab"
            value={selectedLab}
            options={labOptions}
            onChange={pickLab}
          />
          {labError && <p className="s13 status-error" role="alert">{labError}</p>}
          {preview && (
            <div className="stack-sm">
              <div className="kv">
                <span>Effective role</span><span className="b">{preview.effective_role}</span>
                <span>Active</span><span>{preview.active ? "Yes" : "Inactive"}</span>
                <span>Autonomy</span><span>{preview.autonomy_mode === "cyber_range_auto" ? "Cyber-Range Autonomous" : "Supervised"}</span>
              </div>
              <div className="perms-grid">
                {Object.keys(preview.effective).sort().map((action) => {
                  const val = preview.effective[action] ?? "none";
                  const src = preview.sources[action] ?? "matrix";
                  return (
                    <div key={action} className="perms-row">
                      <span className="mono s12 el">{action}</span>
                      <span className="perms-meta">
                        <span className={`chip${val === "none" ? "" : " ac"}`}>{val}</span>
                        <span className="chip mono">{src}</span>
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}
      <ConfirmDialog
        open={pendingOverride !== null}
        title="Apply account-wide permission override?"
        message={pendingOverride ? (
          <div className="stack-sm">
            <p>
              Set <span className="mono b">{pendingOverride.action}</span> to <span className="b">{pendingOverride.next}</span> for{" "}
              <span className="b">@{user.username}</span>?
            </p>
            <p className="cap">
              This override applies across the entire account in <strong>all labs</strong>, even when previewing a single lab.
              It does not grant lab membership and never bypasses empty-slice read-only restrictions. To restrict a student in only
              one lab, edit their per-lab membership permissions in Members instead.
            </p>
          </div>
        ) : ""}
        confirmLabel={pendingOverride?.next === "deny" ? "Apply account-wide deny" : "Apply account-wide allow"}
        danger={pendingOverride?.next === "deny"}
        busy={busyAction !== null}
        onCancel={() => setPendingOverride(null)}
        onConfirm={() => {
          if (pendingOverride) void applyOverride(pendingOverride.action, pendingOverride.next);
        }}
      />
    </SidePanel>
  );
}
