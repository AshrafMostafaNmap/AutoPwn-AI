---
title: Network Baseline & Coverage Closure
description: Audit scan coverage across all in-scope hosts, enumerate open ports and services, and close reconnaissance gaps.
modes: [plan, execute]
services: [ssh, ftp, smb, redis, mysql, postgresql, http, https]
---
# Network Baseline & Coverage Closure

1. **Measure current coverage:** Call `get_coverage` and `list_assets` to find hosts with missing port scans, service detection, or vulnerability checks.
2. **Plan targeted scans:** In `PLAN` mode, propose focused `nmap` (`discover`, `top-ports`, or `service`) and `nuclei` tasks scoped strictly to uncovered in-scope hosts.
3. **Verify each service:** After scans complete, review newly discovered ports and banners via `list_assets` and `read_scan`.
4. **Hand off to deep testing:** Record discovered web servers, databases, and auth portals in `remember` so follow-up web or CVE tasks can inspect them.
