---
title: Auth & Session Security Audit
description: Inspect cookies, localStorage/sessionStorage, JWTs, security headers, CSP, CORS, caching, and console leaks via vault-safe tools and DevTools.
modes: [plan, execute, validate]
services: [http, https]
---
# Auth & Session Security Audit

1. **Inspect login & authenticated views:** Use `browser_session` (`action="navigate"`)/`browser_inspect_dom` (`action="snapshot"`) or `http_request` to exercise login, session, and profile endpoints.
2. **Audit headers, CORS & caching:** Run `http_headers_audit` to detect reflected `Origin` + `ACAC: true`, missing `Secure`/`HttpOnly`/`SameSite` flags, weak CSP directives, missing `Referrer-Policy`/`HSTS`, and cacheable authenticated responses.
3. **Audit vaulted JWTs:** Run `jwt_audit` to check session-captured JWTs for `alg: none`, missing `exp`, dangerous header parameters (`jku`, `jwk`, `kid`, `x5u`), and sensitive claim names — raw tokens and signatures are never exposed.
4. **Audit browser storage & console:** Run `browser_inspect_storage` (`action="audit"`) and `browser_eval_capture` (`action="console"`) to detect tokens in `localStorage`/`sessionStorage`, stack traces, and verbose auth errors.
5. **Safe confirmation & reporting:** In VALIDATE mode, request supervisor-approved `http_replay_mutate` to test auth removal or `Origin` reflection safely. Always reference captured secrets via `«secret:...»` placeholders and record confirmed issues with `record_agent_finding`.
