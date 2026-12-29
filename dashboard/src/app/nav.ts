// Single navigation source of truth (NAV_GROUPS). Role and /api/me/permissions decide what shows;
// the backend enforces RBAC on every API call (guards and hidden links are UX only).

import type { Role } from "../shared/api/client";
import type { MyPermissions } from "./permissions";

export const ICONS: Record<string, string> = {
  mylabs: "M9 3h6M10 3v6L4.8 18.5A1.7 1.7 0 006.3 21h11.4a1.7 1.7 0 001.5-2.5L14 9V3",
  overview: "M5 20v-8M12 20V4M19 20v-5",
  findings: "M12 9v4M12 16.5v.1M10.3 4.2L2.8 17.5A2 2 0 004.5 20.5h15a2 2 0 001.7-3L13.7 4.2a2 2 0 00-3.4 0z",
  scans: "M3 12h4l3-7 4 14 3-7h4",
  approvals: "M12 3l7 3v5c0 4.6-3 8.2-7 10-4-1.8-7-5.4-7-10V6zM9 12l2 2 4-4",
  assets: "M4 5h16v6H4zM4 13h16v6H4zM8 8h.01M8 16h.01",
  reports: "M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6",
  alerts: "M6 17V11a6 6 0 0112 0v6l1.5 2h-15zM10 21h4",
  audit: "M5 4h14v16H5zM9 9h6M9 13h6M9 17h3",
  members: "M9 11a3.5 3.5 0 100-7 3.5 3.5 0 000 7zM2.5 20c0-3.5 3-5.5 6.5-5.5s6.5 2 6.5 5.5M16 4.5a3.5 3.5 0 010 6.5M18 14.8c2 .7 3.5 2.5 3.5 5.2",
  scope: "M8 4H4v4M16 4h4v4M8 20H4v-4M16 20h4v-4M12 9v6M9 12h6",
  labs: "M9 3h6M10 3v6L4.8 18.5A1.7 1.7 0 006.3 21h11.4a1.7 1.7 0 001.5-2.5L14 9V3",
  users: "M12 12a4 4 0 100-8 4 4 0 000 8zM4 21c0-4 3.6-6 8-6s8 2 8 6",
  models: "M12 3v4M12 17v4M3 12h4M17 12h4M8 8h8v8H8z",
  skills: "M13 2L3 14h7l-1 8 10-12h-7l1-8z",
  system: "M4 5h16v11H4zM9 20h6M12 16v4",
  requests: "M4 5h16v9h-5l-3 3-3-3H4zM8 9h8M8 12h5",
};

export const LABELS: Record<string, string> = {
  mylabs: "My labs",
  overview: "Overview",
  findings: "Findings",
  scans: "Scans",
  approvals: "Approvals",
  assets: "Assets",
  reports: "Reports",
  alerts: "Alerts",
  audit: "Audit log",
  members: "Members",
  scope: "Scope and rules",
  labs: "Labs",
  users: "Users",
  models: "Models",
  skills: "Skills",
  system: "System",
  requests: "Requests",
};

export const NAV_CAPABILITY: Record<string, string> = {
  overview: "results.read",
  findings: "results.read",
  assets: "results.read",
  reports: "reports.read",
  alerts: "alerts.read",
  audit: "audit.read",
  members: "members.manage",
  labs: "labs.create",
  users: "users.manage",
  models: "models.manage",
  system: "system.read",
  requests: "lab.approve",
};

export interface NavGroup {
  id: string;
  label: string;
  items: string[];
  collapsible?: boolean;
}

export const NAV_GROUPS: Record<Role, NavGroup[]> = {
  student: [
    { id: "workspace", label: "Workspace", items: ["mylabs", "findings", "scans"] },
    { id: "security", label: "Security", items: ["assets", "reports"] },
    { id: "manage", label: "Tools", items: ["skills"], collapsible: true },
  ],
  supervisor: [
    { id: "workspace", label: "Workspace", items: ["overview", "findings", "scans"] },
    { id: "security", label: "Security", items: ["assets", "approvals", "alerts", "reports"] },
    { id: "manage", label: "Manage", items: ["scope", "members", "skills", "audit"], collapsible: true },
  ],
  admin: [
    { id: "workspace", label: "Workspace", items: ["overview", "findings", "scans"] },
    { id: "security", label: "Security", items: ["assets", "approvals", "alerts", "reports"] },
    { id: "manage", label: "Manage", items: ["requests", "models", "scope", "members", "skills", "labs", "users", "audit", "system"], collapsible: true },
  ],
  viewer: [
    { id: "workspace", label: "Workspace", items: ["overview", "findings", "scans"] },
    { id: "security", label: "Security", items: ["assets", "approvals", "alerts", "reports"] },
    { id: "manage", label: "Lab", items: ["scope", "audit"], collapsible: true },
  ],
};

export function effectiveRole(meRole: Role, labRole?: Role | null): Role {
  return labRole ?? meRole;
}

export function canChat(role: Role): boolean {
  return role === "admin" || role === "supervisor" || role === "student";
}

export function isStaff(role: Role): boolean {
  return role === "admin" || role === "supervisor";
}

export function allowedKeys(role: Role): Set<string> {
  return new Set(NAV_GROUPS[role].flatMap((g) => g.items));
}

export function isNavKeyPermitted(key: string, permissions?: MyPermissions | null): boolean {
  const cap = NAV_CAPABILITY[key];
  if (!cap || !permissions) return true;
  return permissions.effective[cap] !== "none";
}

export function navGroupsFor(role: Role, permissions?: MyPermissions | null): NavGroup[] {
  if (!permissions) return NAV_GROUPS[role];
  return NAV_GROUPS[role]
    .map((group) => ({ ...group, items: group.items.filter((k) => isNavKeyPermitted(k, permissions)) }))
    .filter((group) => group.items.length > 0);
}
