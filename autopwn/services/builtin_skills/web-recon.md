---
title: Web Recon & Surface Mapping
description: Structured web discovery using httpx, katana, ffuf wordlists, HTTP header audits, browser ARIA snapshots, DevTools sources, and JS endpoint extraction.
modes: [plan, execute]
services: [http, https, http-proxy, http-alt]
---
# Web Recon & Surface Mapping

Follow this methodology strictly within the approved lab scope and plan contract:

1. **Baseline inventory:** Call `list_assets` and `get_coverage` to identify all in-scope HTTP/HTTPS endpoints and hostnames.
2. **Active probing & discovery:** Run `httpx` to fingerprint live web services, `katana` to crawl endpoints and JS routes, and `ffuf` with bundled wordlists (`web-common`, `api-common`, or `params-common` in `mode: "param"`) through ProxyGate. Use `http_request` (with `url`, `params`, or `json`) for targeted probes.
3. **Browser & JS attack surface:** Open SPAs with `browser_session` (`action="navigate"`), inspect the `@e1` ARIA snapshot with `browser_inspect_dom` (`action="snapshot"`), then run `browser_inspect_sources` (`action="surface"`). Analyze large JS bundle artifacts with `browser_extract_js_surface` to extract API routes, GraphQL operations, SPA paths, auth headers, and DOM XSS sinks.
4. **Traffic correlation & hygiene:** Use `traffic_inventory`, `traffic_search`, and `http_headers_audit` to map recorded endpoints and spot missing headers, reflected CORS, weak cookies, or cache leaks.
5. **Persist & remember:** Record durable endpoints, auth mechanisms, and hypotheses via `remember`, and persist verified issues via `record_agent_finding`.
