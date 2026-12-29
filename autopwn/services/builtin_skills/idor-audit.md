---
title: IDOR & Access Control Audit
description: Methodology for testing object-level and function-level authorization flaws using traffic_diff, dual-context browser diffing, and supervisor-approved replay mutations.
modes: [plan, execute, validate]
services: [http, https]
---
# IDOR & Access Control Audit

1. **Map object endpoints:** Call `traffic_inventory`, `traffic_search`, and `ffuf` (`api-common`/`params-common`) to identify URLs and parameters containing numeric IDs, UUIDs, slugs, or account-scoped paths (e.g., `/api/users/{id}`, `/rest/basket/{id}`).
2. **Identify auth context:** Inspect vaulted session cookies and tokens via `browser_inspect_storage` (`action="get"`) and `jwt_audit` (secrets stay masked as `«secret:...»` placeholders).
3. **Compare flows & contexts safely:** Use `traffic_diff` to compare two recorded `HttpFlow` responses side by side (status, size delta, headers, JSON keys, body diff). Use `browser_session` (`action="diff_contexts"`) to fetch the same URL in two isolated browser contexts (e.g., authenticated vs unauthenticated).
4. **Supervisor-approved mutation check:** In VALIDATE mode, submit `http_replay_mutate` (e.g., stripping `Authorization` or changing an object ID path on the same host) to confirm broken access control with a clean baseline-vs-mutated diff.
5. **Document evidence:** Record confirmed findings with `record_agent_finding` (exact flow IDs, CWE-639/CWE-862, evidence, remediation). Never perform destructive mutations or touch out-of-scope hosts.
