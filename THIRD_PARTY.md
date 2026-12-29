# Third-Party Notices

AutoPwn-AI builds on the following open-source projects. Each component remains subject to its respective license.

## Backend & Runtime

| Project | Purpose | License |
|---|---|---|
| [FastAPI](https://github.com/fastapi/fastapi) / [Starlette](https://github.com/encode/starlette) / [Uvicorn](https://github.com/encode/uvicorn) | HTTPS REST, WebSocket, and SSE API server | MIT / BSD-3-Clause |
| [SQLAlchemy](https://www.sqlalchemy.org/) & [Alembic](https://alembic.sqlalchemy.org/) | ORM and database migrations | MIT |
| [PostgreSQL](https://www.postgresql.org/) | Relational data store | PostgreSQL License |
| [Redis](https://redis.io/) & [Celery](https://docs.celeryq.dev/) | Task queues, locks, and pub/sub events | RSALv2 / SSPLv1 (Redis) / BSD-3-Clause (Celery) |
| [Pydantic AI (`pydantic-ai-slim`)](https://github.com/pydantic/pydantic-ai) | Structured agent loop & toolset harness | MIT |
| [LiteLLM](https://github.com/BerriAI/litellm) | Provider-agnostic LLM adapter | MIT |
| [Model Context Protocol Python SDK (`mcp`)](https://github.com/modelcontextprotocol/python-sdk) | Streamable HTTP MCP server | MIT |
| [mitmproxy](https://mitmproxy.org/) | Scope-enforcing HTTP/HTTPS `ProxyGate` | MIT |
| [Playwright](https://playwright.dev/) | Remote isolated Chromium & CDP automation | Apache-2.0 |
| [Pillow](https://python-pillow.org/) | Image CDR pixel re-encoding for multimodal uploads | MIT-CMU |
| [argon2-cffi](https://github.com/hynek/argon2-cffi) & [cryptography](https://cryptography.io/) | Password hashing, TLS, and encrypted session vaults | MIT / Apache-2.0 / BSD |

## Assessment Binaries (Worker Image)

| Tool | Purpose | License |
|---|---|---|
| [Nmap](https://nmap.org/) | Host discovery, port & service enumeration, safe NSE | NPSL |
| [Nuclei](https://github.com/projectdiscovery/nuclei) & [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | Template-based vulnerability detection | MIT |
| [httpx](https://github.com/projectdiscovery/httpx), [katana](https://github.com/projectdiscovery/katana), [tlsx](https://github.com/projectdiscovery/tlsx), [subfinder](https://github.com/projectdiscovery/subfinder), [dnsx](https://github.com/projectdiscovery/dnsx) | Web, TLS, and DNS reconnaissance | MIT |
| [ffuf](https://github.com/ffuf/ffuf) | Allowlisted wordlist content discovery | MIT |
| [gau](https://github.com/lc/gau) | Passive URL discovery | MIT |

## Frontend & Optional Cyber Range

| Project | Purpose | License |
|---|---|---|
| [React](https://react.dev/), [React Router](https://reactrouter.com/), [Vite](https://vite.dev/) | Dashboard SPA and bundler | MIT |
| [Geist & Geist Mono (`@fontsource-variable/geist`)](https://vercel.com/font) | UI and monospace typography | OFL-1.1 |
| [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) *(optional `--with-lab`)* | Isolated educational web target | MIT |
