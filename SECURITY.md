# Security policy

## Authorized use only

AutoPwn performs real network actions. Use it **only** against systems you own or are
explicitly authorized in writing to test, inside the agreed scope. By default that means
the isolated cyber range (`172.30.66.0/24`). When the optional `compose.proxy-egress.yaml`
overlay (`ADR G98`) is enabled for authorized external web targets, every request from the
isolated browser still routes through `ProxyGate` (`mitmproxy`), which enforces resolved-IP
`lab ∩ slice` scope checks and unconditionally blocks cloud metadata/IMDS (`169.254.0.0/16`,
`metadata.google.internal`), loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0/8`, `::`),
and IPv6 link-local (`fe80::/10`) addresses including IPv4-mapped IPv6 (`::ffff:*`) forms.

By design it has no exploitation, exfiltration or denial-of-service capability. Target-touching
operations check scope on resolved IP addresses via `Policy.check` before network traffic,
account and capability authorization runs through `effective_permissions`, and recorded
security-relevant operations are appended to a hash-chained (tamper-evident) `audit_events`
trail hardened for non-owner database roles via `REVOKE` and a `BEFORE UPDATE OR DELETE`
trigger (`0003_user_permission_overrides.py`). Table-level `TRUNCATE` hardening and database
superuser controls remain deployment/host responsibilities outside those triggers.

## Runtime isolation & keys

- **LLM provider keys** are written by an admin in the Models page and stored on the server only
  (`llm.json`, file mode `0600`, `/data/llm`). The API never returns, logs or audits a key and
  never calls a provider; `agent` mounts `/data/llm:ro` and is the only container calling providers.
- **Least-privilege worker:** `worker` drops via `setpriv` to `uid/gid 10001` with ambient
  `CAP_NET_RAW`/`CAP_NET_ADMIN` only (bounding set stripped via `--bounding-set=-all,+net_raw,+net_admin`),
  `no-new-privileges:true`, and `HOME=/data` / `XDG_CONFIG_HOME=/data/.config`.
- **Browser vs. browser-worker isolation:** Only `browser` (Playwright Chromium) is confined
  strictly to `agent_net` (`internal: true`, zero DB/Redis, zero direct internet, `init: true`
  to reap exited Chromium child processes). `browser-worker` connects to both `agent_net` and
  `backend` and receives PostgreSQL/Redis configuration to consume the `browser` Celery queue
  and persist flow/artifact metadata; it has no `egress` or `lab` network attachment.
- **Image upload CDR:** User image attachments (PNG/JPEG/WEBP, `<=5 MB`, `<=4`/msg) are validated
  by magic bytes and pixel-re-encoded via `Pillow>=13` to strip EXIF/XMP/polyglots. SVG/HTML are
  rejected; `?download=1` serves `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`,
  and `Content-Security-Policy: default-src 'none'; sandbox`.
- **Secrets & untrusted data:** Sensitive tokens/cookies reach the model only as `«secret:…»`
  placeholders (benign short preference cookies like `language=en` are excluded to avoid corrupting
  URLs/text). Tool output is wrapped in randomized `envelope` frames and treated as untrusted data.
- **Tenant & historical isolation:** Each user's chat sessions, tool runs, traffic and results are
  isolated from other users. New student memberships default to an empty target slice
  (`student_slice_policy: "isolated"`, read-only until a supervisor or admin assigns targets).
  `viewer` is read-only across all lab and platform mutations (`400` on mutating overrides; own
  password rotation remains self-service). Removed lab members keep owner-only read-only access
  to historical sessions (`G95`).

## Reporting a vulnerability

Please do not open a public issue for a security problem in the tool itself. Report it
privately to the project maintainer with what you found, how to reproduce it and the version.
In scope: anything that could leak provider keys or secrets, run commands outside the curated
toolset, bypass scope, SSRF/IMDS guards, authorization, roles, approvals or the audit log, let one
user reach another user's data, or let a target or a tool's output change the agent's safety behaviour.
