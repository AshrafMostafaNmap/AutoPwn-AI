// Route table: a public login, then everything behind RequireAuth inside the Layout shell. Every
// page is lazy-loaded (a small entry chunk), and keyed pages are gated by labRole + permissions.

import { lazy, Suspense, type ReactNode } from "react";
import { createBrowserRouter, Navigate } from "react-router-dom";

import { useAuth } from "./AuthProvider";
import { RouteErrorFallback } from "./ErrorBoundary";
import { canChatWithPermissions, homePath, RequireAuth, RequireKey } from "./guard";
import { useLabs } from "./LabProvider";
import Layout from "./Layout";
import { effectiveRole } from "./nav";
import { useMyPermissions } from "./permissions";

const Login = lazy(() => import("../features/auth/Login"));
const Chat = lazy(() => import("../features/chat/Chat"));
const Profile = lazy(() => import("../features/profile/Profile"));
const ChangePassword = lazy(() => import("../features/auth/ChangePassword"));
const Findings = lazy(() => import("../features/findings/Findings"));
const Approvals = lazy(() => import("../features/approvals/Approvals"));
const Scans = lazy(() => import("../features/scans/Scans"));
const Assets = lazy(() => import("../features/assets/Assets"));
const Reports = lazy(() => import("../features/reports/Reports"));
const Alerts = lazy(() => import("../features/alerts/Alerts"));
const Audit = lazy(() => import("../features/audit/Audit"));
const Overview = lazy(() => import("../features/overview/Overview"));
const Labs = lazy(() => import("../features/labs/Labs"));
const Users = lazy(() => import("../features/users/Users"));
const System = lazy(() => import("../features/system/System"));
const Members = lazy(() => import("../features/members/Members"));
const Scope = lazy(() => import("../features/labs/Scope"));
const MyLabs = lazy(() => import("../features/labs/MyLabs"));
const Models = lazy(() => import("../features/models/Models"));
const Skills = lazy(() => import("../features/skills/Skills"));
const Requests = lazy(() => import("../features/requests/Requests"));

const REAL: Record<string, ReactNode> = {
  mylabs: <MyLabs />,
  overview: <Overview />,
  findings: <Findings />,
  approvals: <Approvals />,
  scans: <Scans />,
  assets: <Assets />,
  reports: <Reports />,
  alerts: <Alerts />,
  audit: <Audit />,
  labs: <Labs />,
  users: <Users />,
  system: <System />,
  members: <Members />,
  scope: <Scope />,
  models: <Models />,
  skills: <Skills />,
  requests: <Requests />,
};

function Load({ children }: { children: ReactNode }) {
  return <Suspense fallback={<div className="page" aria-busy="true" />}>{children}</Suspense>;
}

function Index() {
  const { me } = useAuth();
  const { current } = useLabs();
  const perms = useMyPermissions(me?.id, current?.id);
  const role = me ? (perms?.effective_role ?? effectiveRole(me.role, current?.role)) : null;
  return <Navigate to={role ? homePath(role, perms) : "/login"} replace />;
}

function ChatRoute({ allowHistorical = false }: { allowHistorical?: boolean }) {
  const { me } = useAuth();
  const { current } = useLabs();
  const perms = useMyPermissions(me?.id, current?.id);
  const role = me ? (perms?.effective_role ?? effectiveRole(me.role, current?.role)) : null;
  const awaitingSlice = perms?.sources["agent.chat"] === "empty_slice";
  if (!allowHistorical && !awaitingSlice && role && !canChatWithPermissions(role, perms)) {
    return <Navigate to={homePath(role, perms)} replace />;
  }
  return <Load><Chat /></Load>;
}

export const router = createBrowserRouter([
  { path: "/login", element: <Load><Login /></Load>, errorElement: <RouteErrorFallback /> },
  {
    path: "/",
    element: <RequireAuth><Layout /></RequireAuth>,
    errorElement: <RouteErrorFallback />,
    children: [
      { index: true, element: <Index /> },
      { path: "change-password", element: <Load><ChangePassword /></Load> },
      { path: "chat", element: <ChatRoute /> },
      { path: "chat/:sessionId", element: <ChatRoute allowHistorical /> },
      { path: "profile", element: <Load><Profile /></Load> },
      ...Object.entries(REAL).map(([key, page]) => ({
        path: key,
        element: <RequireKey navKey={key}><Load>{page}</Load></RequireKey>,
      })),
      { path: "*", element: <Index /> },
    ],
  },
]);
