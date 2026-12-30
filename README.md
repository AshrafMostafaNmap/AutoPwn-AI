<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/hero-dark.svg">
    <img src=".github/assets/hero-light.svg" width="100%" alt="AutoPwn-AI">
  </picture>
</p>

<p align="center"><strong>Review security findings, manage lab access, and trace decisions back to the evidence.</strong></p>

<p align="center">
  <a href="https://ashrafmostafanmap.github.io/AutoPwn-AI/"><img alt="Project Website" src="https://img.shields.io/badge/Website-Live-126b32?labelColor=252b28"></a>
  <a href="https://github.com/AshrafMostafaNmap/AutoPwn-AI/actions/workflows/ci.yml"><img alt="CI on main" src="https://img.shields.io/github/actions/workflow/status/AshrafMostafaNmap/AutoPwn-AI/ci.yml?branch=main&amp;label=CI&amp;logo=githubactions&amp;logoColor=white&amp;labelColor=252b28"></a>
  <a href="https://github.com/AshrafMostafaNmap/AutoPwn-AI/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/AshrafMostafaNmap/AutoPwn-AI?label=release&amp;labelColor=252b28&amp;color=126b32"></a>
  <a href="https://github.com/AshrafMostafaNmap/AutoPwn-AI/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/AshrafMostafaNmap/AutoPwn-AI?style=flat&amp;logo=github&amp;labelColor=252b28&amp;color=126b32"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/github/license/AshrafMostafaNmap/AutoPwn-AI?labelColor=252b28&amp;color=126b32"></a>
</p>

<p align="center">
  <a href="https://ashrafmostafanmap.github.io/AutoPwn-AI/">Website</a> · <a href="#overview">Overview</a> · <a href="#features">Features</a> · <a href="#demo">Demo</a> · <a href="#architecture">Architecture</a> · <a href="#tech-stack">Tech Stack</a> · <a href="#quick-start">Quick Start</a> · <a href="#license">License</a>
</p>

## Overview

AutoPwn-AI is a self-hosted security testing platform for universities and small security teams. Each lab has its own members, authorized scope, findings, and audit history. Administrators manage lab configuration and staff memberships; supervisors assign students target subsets of the lab (new students start isolated/read-only by default), and viewers hold read-only access to lab results and reports.

> [!IMPORTANT]
> Use AutoPwn-AI only on systems you own or have written permission to test. Read the [security policy](SECURITY.md) before working in a lab.

![Dark dashboard for University Lab with 24 open findings, a severity breakdown, and an eight-scan trend](.github/assets/overview.png)

## Features

| Task | What you can do |
| --- | --- |
| Manage a class | Review join requests, assign roles, and restrict each student to a subset of the lab’s approved addresses. |
| Prioritize findings | Compare severity trends, inspect supporting evidence, and review risk acceptances that are about to expire. |
| Review AI assistance | Read a proposed plan in chat, check its scope, and review approval decisions alongside the session history. |
| Trace changes | Filter audit events by action or actor, verify the hash chain, and export the log as NDJSON. |
| Share results | Export Markdown reports for people and SARIF for tools that consume structured findings. |

## Demo

### End-to-End Dashboard Walkthrough (`1m 09s` · 720p HD)

Watch an administrator sign in, create an isolated `172.30.66.0/24` lab (`student_slice_policy: isolated`), import students via CSV and apply atomic bulk target slices, review and approve a live student join request, and verify the SHA-256 audit hash chain:

<p align="center">
  <a href="https://ashrafmostafanmap.github.io/AutoPwn-AI/#demo">
    <img src=".github/assets/walkthrough-preview.gif" width="100%" alt="AutoPwn-AI dashboard walkthrough preview: admin sign-in, isolated lab creation, student CSV import and bulk slices, student join request, admin approval, and audit hash chain verification">
  </a>
</p>

<p align="center">
  <a href="https://ashrafmostafanmap.github.io/AutoPwn-AI/#demo"><strong>▶ Watch the full 1m 09s HD video with interactive chapters</strong></a> · <a href="website/assets/walkthrough-isolated-lab.mp4">Download MP4 (720p, 1.3 MB)</a>
</p>

The screenshots above and below use the React dashboard with sample data. In **Overview**, the last bar shows seven critical or high findings. The severity chart breaks those down into two critical and five high.

In **Audit**, select **Verify chain** to check the integrity of the event history. The animation illustrates the last three links in a 128-entry example.

![An illustrated chain verification connects events 126 through 128 and returns Chain intact](.github/assets/audit-check.svg)

<details>
<summary><strong>View the Audit screen in light mode</strong></summary>

![Light dashboard showing the verified audit chain, action and actor filters, and sample membership events](.github/assets/audit.png)

</details>

## Architecture

![React sends requests to FastAPI. Services enforce policy and use PostgreSQL for persistence. Redis queues carry background jobs to Celery workers.](.github/assets/architecture.svg)

The dashboard asks the API for lab data. Services check access and apply lab rules before reading or changing records. PostgreSQL stores findings and audit events. Background jobs run separately, and the dashboard receives updates over WebSocket with an SSE fallback.

[System architecture](docs/ARCHITECTURE.md) · [Data model](docs/architecture/02-data.md) · [Roles and permissions](docs/architecture/03-api-and-roles.md) · [Design decisions](docs/architecture/DECISIONS.md)

## Tech Stack

<table>
  <tr>
    <td align="center" width="400">
      <strong>Dashboard</strong><br><br>
      <img src="https://skillicons.dev/icons?i=react,ts,vite" width="108" alt="React, TypeScript, Vite"><br>
      <sub>React, TypeScript, Vite</sub><br><br>
      <img src="https://img.shields.io/badge/Tests-Vitest-126b32?labelColor=252b28" alt="Vitest">
    </td>
    <td align="center" width="400">
      <strong>Backend</strong><br><br>
      <img src="https://skillicons.dev/icons?i=py,fastapi" width="86" alt="Python, FastAPI"><br>
      <sub>Python, FastAPI</sub><br><br>
      <img src="https://img.shields.io/badge/Jobs-Celery-126b32?labelColor=252b28" alt="Celery">
    </td>
  </tr>
  <tr>
    <td align="center" width="400">
      <strong>Data</strong><br><br>
      <img src="https://skillicons.dev/icons?i=postgres,redis" width="86" alt="PostgreSQL, Redis"><br>
      <sub>PostgreSQL, Redis</sub><br><br>
      <img src="https://img.shields.io/badge/ORM-SQLAlchemy-126b32?labelColor=252b28" alt="SQLAlchemy">
    </td>
    <td align="center" width="400">
      <strong>Delivery</strong><br><br>
      <img src="https://skillicons.dev/icons?i=docker,githubactions" width="86" alt="Docker, GitHub Actions"><br>
      <sub>Docker, GitHub Actions</sub><br><br>
      <img src="https://img.shields.io/badge/Images-GHCR-126b32?labelColor=252b28" alt="GitHub Container Registry">
    </td>
  </tr>
</table>

## Quick Start

If you already have access to a lab as an administrator, supervisor, or viewer, start with a read-only review (students do not have audit-log access by default and start with an empty read-only slice until a supervisor assigns targets).

1. Sign in to the dashboard and select your lab in the sidebar.
2. Open **Overview** (staff/viewers) or **Findings** to inspect the evidence behind a finding.
3. Open **Audit log** (admin, supervisor, or viewer) and filter by actor or action to see who changed what.

The [deployment guide](docs/DEPLOYMENT.md) covers server sizing, classroom and team profiles, TLS, and backups. The [dashboard guide](design/README.md) describes the available screens and both themes.

## License

AutoPwn-AI is available under the [MIT License](LICENSE). Bundled components retain their [third-party licenses](THIRD_PARTY.md).

<p align="center">
  <a href="#overview">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset=".github/assets/footer-dark.svg">
      <img src=".github/assets/footer-light.svg" width="100%" alt="Back to overview">
    </picture>
  </a>
</p>
