"""Regression checks for deploy/server Dockerfiles, compose.yaml, install.sh, and LF line endings."""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
DEPLOY_SERVER = ROOT / "deploy" / "server"
PYPROJECT = ROOT / "pyproject.toml"
CI_YML = ROOT / ".github" / "workflows" / "ci.yml"
RELEASE_YML = ROOT / ".github" / "workflows" / "release.yml"
DEPENDABOT_YML = ROOT / ".github" / "dependabot.yml"


def _load_compose() -> dict:
    return yaml.safe_load((DEPLOY_SERVER / "compose.yaml").read_text(encoding="utf-8"))


def test_pyproject_security_pins():
    data = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    deps = list(data["project"]["dependencies"])
    opt_deps = [item for group in data["project"].get("optional-dependencies", {}).values() for item in group]
    all_deps = deps + opt_deps
    assert not any(d.lower().startswith("tenacity") for d in all_deps), "tenacity must be removed"
    assert "Pillow>=13.0.0" in deps
    required = {
        "pydantic-ai-slim>=2.84.0,<3.0",
        "litellm>=1.115.1,<2.0",
        "mcp>=2.4.1,<3.0",
        "cryptography>=50.0.2,<=50.0.2",
        "PyJWT>=2.15.1,<3",
        "argon2-cffi>=25.1.0",
        "sqlalchemy>=2.0.59",
        "alembic>=1.20.1",
        "celery>=5.7.0",
        "psycopg[binary]>=3.3",
        "playwright==1.66.1",
        "mitmproxy>=12.3.2,<13",
    }
    missing = required - set(all_deps)
    assert not missing, f"missing required security pins: {sorted(missing)}"


def test_deploy_server_files_use_lf_line_endings():
    for path in sorted(DEPLOY_SERVER.rglob("*")):
        if not path.is_file() or path.name.startswith(".") or path.name.endswith(".secret"):
            continue
        raw = path.read_bytes()
        assert b"\r\n" not in raw, f"{path.relative_to(DEPLOY_SERVER)} contains CRLF line endings"


def test_server_dockerfile_cleans_build_and_creates_uid_gid_10001():
    text = (DEPLOY_SERVER / "Dockerfile").read_text(encoding="utf-8")
    assert "rm -rf autopwn build *.egg-info" in text
    assert "groupadd --system --gid 10001 autopwn" in text
    assert "--uid 10001 --gid 10001" in text


def test_worker_uses_setpriv_without_nmap_setcap():
    df = (DEPLOY_SERVER / "Dockerfile").read_text(encoding="utf-8")
    assert "setcap" not in df
    assert "/usr/bin/nmap" not in df
    assert "groupadd --system --gid 10001 autopwn" in df
    assert "useradd --system --uid 10001 --gid 10001" in df

    compose = _load_compose()
    x_app = compose["x-app"]
    assert x_app["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in x_app["security_opt"]

    services = compose["services"]
    root_services = [name for name, cfg in services.items() if str(cfg.get("user", "")) == "0:0"]
    assert root_services == ["worker"], f"only worker may use user 0:0, got {root_services}"

    worker = services["worker"]
    assert worker["cap_add"] == ["NET_RAW", "NET_ADMIN", "SETUID", "SETGID", "SETPCAP"]
    entry = " ".join(worker["entrypoint"]) if isinstance(worker["entrypoint"], list) else worker["entrypoint"]
    expected = (
        "setpriv --reuid=10001 --regid=10001 --clear-groups "
        "--inh-caps=+net_raw,+net_admin --ambient-caps=+net_raw,+net_admin "
        "--bounding-set=-all,+net_raw,+net_admin"
    )
    assert expected in entry
    assert worker["command"] == ["worker"]


def test_agent_mounts_llm_dir_readonly():
    compose = _load_compose()
    agent_vols = compose["services"]["agent"]["volumes"]
    assert "autopwn_llm:/data/llm:ro" in agent_vols
    assert not any("/data/llm/" in v for v in agent_vols), "must mount directory /data/llm:ro, never a single file"
    api_vols = compose["services"]["api"]["volumes"]
    assert "autopwn_llm:/data/llm" in api_vols, "api writes llm.json so /data/llm must be read-write on api"


def test_compose_pins_pg16_redis7_and_browser_context():
    compose = _load_compose()
    assert compose["services"]["postgres"]["image"] == "postgres:16.16-alpine"
    assert compose["services"]["redis"]["image"] == "redis:7.4.11-alpine"
    assert compose["services"]["browser"]["build"]["context"] == "../.."
    assert compose["services"]["browser"]["build"]["dockerfile"] == "deploy/server/Dockerfile.browser"


def test_browser_dockerfile_runs_as_non_root_pwuser():
    text = (DEPLOY_SERVER / "Dockerfile.browser").read_text(encoding="utf-8")
    assert "USER pwuser" in text


def test_playwright_server_and_client_versions_match():
    project = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]
    deps = project["optional-dependencies"]["browser"]
    version = next(dep.removeprefix("playwright==") for dep in deps if dep.startswith("playwright=="))
    browser = (DEPLOY_SERVER / "Dockerfile.browser").read_text(encoding="utf-8")
    assert f"FROM mcr.microsoft.com/playwright:v{version}-noble" in browser.splitlines()
    assert f"playwright@{version}" in browser.split()
    default = f"${{AUTOPWN_BROWSER_IMAGE:-autopwn-browser:v{version}}}"
    assert _load_compose()["services"]["browser"]["image"] == default
    assert default in (ROOT / "tools" / "pack_release.sh").read_text(encoding="utf-8")


def test_compose_hardening_and_log_rotation():
    text = (DEPLOY_SERVER / "compose.yaml").read_text(encoding="utf-8")
    assert "cap_add: [NET_RAW, NET_ADMIN, SETUID, SETGID, SETPCAP]" in text
    assert "--bounding-set=-all,+net_raw,+net_admin" in text
    assert '"--maxmemory", "128mb"' in text
    assert '"--maxmemory-policy", "noeviction"' in text
    assert 'max-size: "10m"' in text
    assert 'max-file: "3"' in text
    assert "no-new-privileges:true" in text


def test_install_sh_writes_mcp_allowed_hosts():
    text = (DEPLOY_SERVER / "install.sh").read_text(encoding="utf-8")
    assert "AUTOPWN_MCP_ALLOWED_HOSTS" in text
    assert "127.0.0.1:" in text and "localhost:" in text


def test_compose_splits_volumes_removes_blanket_env_file_and_hardens_services():
    text = (DEPLOY_SERVER / "compose.yaml").read_text(encoding="utf-8")
    assert "env_file:" not in text
    for vol in ("autopwn_llm:", "autopwn_vaults:", "autopwn_evidence:", "autopwn_tls:", "autopwn_proxy:", "autopwn_skills:"):
        assert vol in text
    assert "cap_drop: [ALL]" in text
    assert "pids_limit:" in text
    assert "postgres-init:/docker-entrypoint-initdb.d:ro" in text
    assert "target: runtime" in text
    assert "target: worker" in text


def test_postgres_init_roles_script_is_idempotent_and_least_privilege():
    sql = (DEPLOY_SERVER / "postgres-init" / "01-roles.sql").read_text(encoding="utf-8")
    for role in ("autopwn_worker", "autopwn_beat", "autopwn_agent", "autopwn_proxy", "autopwn_browser"):
        assert role in sql
    assert "ALTER DEFAULT PRIVILEGES" in sql


def test_lab_compose_hardens_juice_shop_bind_and_masquerade():
    lab = (DEPLOY_SERVER.parent / "lab" / "docker-compose.yml").read_text(encoding="utf-8")
    assert 'enable_ip_masquerade: "false"' in lab
    assert "${AUTOPWN_JUICE_BIND:-127.0.0.1}:3000:3000" in lab
    assert "mem_limit:" in lab


def test_lab_files_use_lf_and_ground_truth_includes_juice_shop():
    import json

    lab_dir = DEPLOY_SERVER.parent / "lab"
    for path in sorted(lab_dir.rglob("*")):
        if path.is_file():
            raw = path.read_bytes()
            assert b"\r\n" not in raw, f"{path.relative_to(lab_dir)} contains CRLF line endings"
    truth = json.loads((lab_dir / "ground_truth.json").read_text(encoding="utf-8"))
    assert set(truth["hosts"]) >= {
        "172.30.66.10", "172.30.66.11", "172.30.66.12", "172.30.66.13", "172.30.66.14",
        "172.30.66.20",
    }
    assert truth["hosts"]["172.30.66.20"]["tcp"] == [3000]


def test_dockerfile_verifies_sha256_pins_templates_and_has_worker_target():
    df = (DEPLOY_SERVER / "Dockerfile").read_text(encoding="utf-8")
    assert "sha256sum -c" in df
    assert "FFUF_VERSION=2.3.0" in df
    assert "b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb" in df
    assert "e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8" in df
    assert "dfecedc31364d70b7291b347c74fd4d1d3185d30301c025b7490717d29daf28a" in df
    assert "NUCLEI_TEMPLATES_VERSION" in df
    assert "archive/refs/heads/main.tar.gz" not in df
    assert "FROM runtime AS worker" in df
    assert "AUTOPWN_NUCLEI_TEMPLATES=/opt/autopwn/nuclei-templates" in df
    assert "/data/.config/ffuf/scraper" in df
    assert "chown -R autopwn:autopwn /data/.config" in df


def test_roles_sql_contains_guarded_revoke_and_install_reruns_post_migrate():
    sql = (DEPLOY_SERVER / "postgres-init" / "01-roles.sql").read_text(encoding="utf-8")
    assert "DO $$" in sql
    assert "to_regclass('public.audit_events')" in sql
    assert "to_regclass('public.audit_head')" in sql
    roles = "autopwn_worker, autopwn_beat, autopwn_agent, autopwn_proxy, autopwn_browser"
    assert f"REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.audit_events FROM {roles};" in sql
    assert f"REVOKE DELETE, TRUNCATE ON TABLE public.audit_head FROM {roles};" in sql

    install_sh = (DEPLOY_SERVER / "install.sh").read_text(encoding="utf-8")
    migrate_idx = install_sh.index("autopwn migrate")
    post_roles_idx = install_sh.find("01-roles.sql", migrate_idx)
    assert post_roles_idx != -1, "install.sh must re-run 01-roles.sql AFTER autopwn migrate"


def test_dashboard_build_ci_and_types_use_the_same_node_major():
    workflow = yaml.safe_load(CI_YML.read_text(encoding="utf-8"))
    steps = workflow["jobs"]["dashboard"]["steps"]
    setup = next(step for step in steps if step.get("uses", "").startswith("actions/setup-node@"))
    major = setup["with"]["node-version"]
    package = json.loads((ROOT / "dashboard" / "package.json").read_text(encoding="utf-8"))
    assert package["devDependencies"]["@types/node"].split(".")[0] == major
    dockerfile = (DEPLOY_SERVER / "Dockerfile").read_text(encoding="utf-8")
    assert f"FROM node:{major}-bookworm-slim AS web" in dockerfile.splitlines()


def test_ci_runs_dashboard_alembic_and_matches_pg16():
    text = CI_YML.read_text(encoding="utf-8")
    assert "postgres:16.16-alpine" in text
    assert "redis:7.4.11-alpine" in text
    uses = re.findall(r"uses:\s*([^\s#]+)", text)
    assert uses, "ci.yml must use GitHub Actions"
    for ref in uses:
        assert re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}", ref), f"unpinned action in ci.yml: {ref}"
    assert any(u.startswith("actions/checkout@") for u in uses)
    assert any(u.startswith("actions/setup-python@") for u in uses)
    assert any(u.startswith("actions/setup-node@") for u in uses)
    assert ".[proxy,browser" in text or "proxy,browser" in text
    assert "npm run gate" in text
    assert "upgrade head" in text
    assert "downgrade -1" in text
    assert "pip-audit" in text
    assert "npm audit --audit-level=high" in text
    assert "radon" in text
    assert "vulture" in text
    assert "bash -n" in text and "install.sh" in text
    assert "docker compose" in text and "config --quiet" in text
    assert "compose.elastic-10gb.yaml" in text
    assert DEPENDABOT_YML.is_file(), ".github/dependabot.yml must exist"
    dep_cfg = yaml.safe_load(DEPENDABOT_YML.read_text(encoding="utf-8"))
    ecosystems = {u["package-ecosystem"] for u in dep_cfg["updates"]}
    assert {"pip", "npm", "github-actions", "docker"} <= ecosystems


def test_release_workflow_pins_shas_and_builds_multiarch_images():
    assert RELEASE_YML.is_file(), ".github/workflows/release.yml must exist"
    text = RELEASE_YML.read_text(encoding="utf-8")
    uses = re.findall(r"uses:\s*([^\s#]+)", text)
    assert uses, "release.yml must use GitHub Actions"
    for ref in uses:
        assert re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}", ref), f"unpinned action in release.yml: {ref}"
    cfg = yaml.safe_load(text)
    assert "images" in cfg["jobs"] and "merge" in cfg["jobs"] and "github-release" in cfg["jobs"]
    includes = cfg["jobs"]["images"]["strategy"]["matrix"]["include"]
    pairs = {(row["component"], row["platform"]) for row in includes}
    assert pairs == {
        ("server", "linux/amd64"), ("server", "linux/arm64"),
        ("worker", "linux/amd64"), ("worker", "linux/arm64"),
        ("browser", "linux/amd64"), ("browser", "linux/arm64"),
    }
    assert "ghcr.io" in text
    assert "attest-build-provenance" in text


def test_installer_e2e_workflow_pins_shas_and_verifies_one_command_install():
    wf_path = ROOT / ".github" / "workflows" / "installer-e2e.yml"
    assert wf_path.is_file(), ".github/workflows/installer-e2e.yml must exist"
    text = wf_path.read_text(encoding="utf-8")
    uses = re.findall(r"uses:\s*([^\s#]+)", text)
    assert uses, "installer-e2e.yml must use GitHub Actions"
    for ref in uses:
        assert re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}", ref), f"unpinned action: {ref}"
    cfg = yaml.safe_load(text)
    triggers = cfg.get("on") or cfg.get(True) or {}
    assert "workflow_dispatch" in triggers and "pull_request" in triggers
    assert "doctor --isolation" in text
    assert "uninstall --purge --yes" in text
    assert "raw.githubusercontent.com" in text


def test_dockerfile_and_compose_support_debian_mirror():
    df = (DEPLOY_SERVER / "Dockerfile").read_text(encoding="utf-8")
    assert "ARG DEBIAN_MIRROR=" in df
    compose = _load_compose()
    assert compose["services"]["api"]["build"]["args"]["DEBIAN_MIRROR"] == "${DEBIAN_MIRROR:-}"
    assert compose["services"]["worker"]["build"]["args"]["DEBIAN_MIRROR"] == "${DEBIAN_MIRROR:-}"


def test_license_and_third_party_notices_exist():
    lic = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "MIT License" in lic and "Permission is hereby granted, free of charge" in lic
    project = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]
    assert project["license"] == "MIT"
    assert "LICENSE" in project["license-files"]
    dockerfile = (DEPLOY_SERVER / "Dockerfile").read_text(encoding="utf-8")
    before_install = dockerfile.split("pip install", 1)[0]
    assert re.search(r"^COPY .*\bLICENSE\b", before_install, re.MULTILINE)
    tp = (ROOT / "THIRD_PARTY.md").read_text(encoding="utf-8")
    assert "nuclei" in tp.lower() and "playwright" in tp.lower()


def test_verify_isolation_and_gate_hardening():
    verify_bytes = (ROOT / "tools" / "verify_isolation.sh").read_bytes()
    assert b"\r\n" not in verify_bytes, "tools/verify_isolation.sh contains CRLF line endings"
    verify = verify_bytes.decode("utf-8")
    assert "2368" in verify and "4544" in verify
    assert "tr -d '\\r'" in verify
    assert "compose exec -T api python" in verify

    gate = (ROOT / "tools" / "gate.sh").read_text(encoding="utf-8")
    assert '"$bin/lint-imports" --no-cache | tail' not in gate
    assert 'printf \'%s\\n\' "$lint_out" >&2' in gate
    assert "lint-imports" in gate


def test_compose_proxy_egress_overlay_only_attaches_proxy_to_egress():
    overlay_path = DEPLOY_SERVER / "compose.proxy-egress.yaml"
    assert overlay_path.is_file(), "deploy/server/compose.proxy-egress.yaml must exist"
    overlay = yaml.safe_load(overlay_path.read_text(encoding="utf-8"))
    assert set(overlay["services"].keys()) == {"proxy"}
    nets = overlay["services"]["proxy"]["networks"]
    assert isinstance(nets, dict), "proxy networks in overlay must use mapping syntax to merge with compose.lab.yaml"
    assert nets["egress"] == {"gw_priority": 100}
    assert nets["backend"] == {"gw_priority": 0}
    assert "agent_net" in nets and (nets["agent_net"] is None or nets["agent_net"] == {})


def test_compose_8gb_memory_limits_browser_init_and_worker_home():
    compose = _load_compose()
    services = compose["services"]
    expected_mem = {
        "postgres": "${AUTOPWN_MEM_POSTGRES:-512m}",
        "redis": "${AUTOPWN_MEM_REDIS:-256m}",
        "api": "${AUTOPWN_MEM_API:-512m}",
        "beat": "${AUTOPWN_MEM_BEAT:-256m}",
        "agent": "${AUTOPWN_MEM_AGENT:-1280m}",
        "worker": "${AUTOPWN_MEM_WORKER:-768m}",
        "proxy": "${AUTOPWN_MEM_PROXY:-512m}",
        "browser": "${AUTOPWN_MEM_BROWSER:-2048m}",
        "browser-worker": "${AUTOPWN_MEM_BROWSER_WORKER:-512m}",
    }
    for svc, limit in expected_mem.items():
        assert services[svc]["mem_limit"] == limit, f"{svc} mem_limit mismatch"
    assert services["browser"]["init"] is True
    assert services["browser"]["shm_size"] == "${AUTOPWN_BROWSER_SHM:-1gb}"
    assert services["worker"]["environment"]["HOME"] == "/data"
    assert services["worker"]["environment"]["XDG_CONFIG_HOME"] == "/data/.config"
    for svc in ("api", "beat", "browser", "browser-worker"):
        assert "egress" not in services[svc]["networks"], f"{svc} must never attach to egress"

    df = (DEPLOY_SERVER / "Dockerfile").read_text(encoding="utf-8")
    assert "HOME=/data" in df
    assert "XDG_CONFIG_HOME=/data/.config" in df
    assert "chmod -R a+rX /opt/autopwn/nuclei-templates" in df

    env_ex = (DEPLOY_SERVER / "env.example").read_text(encoding="utf-8")
    for line in (
        "AUTOPWN_MEM_POSTGRES=512m",
        "AUTOPWN_MEM_REDIS=256m",
        "AUTOPWN_MEM_API=512m",
        "AUTOPWN_MEM_BEAT=256m",
        "AUTOPWN_MEM_AGENT=1280m",
        "AUTOPWN_MEM_WORKER=768m",
        "AUTOPWN_MEM_PROXY=512m",
        "AUTOPWN_MEM_BROWSER=2048m",
        "AUTOPWN_MEM_BROWSER_WORKER=512m",
    ):
        assert line in env_ex


def test_scripts_support_proxy_egress_flag_and_toggle():
    srv = (DEPLOY_SERVER / "autopwn-server").read_text(encoding="utf-8")
    assert ".proxy-egress-on" in srv
    assert "AUTOPWN_PROXY_EGRESS=1" in srv
    assert "compose.proxy-egress.yaml" in srv
    assert "--proxy-egress" in srv
    assert "proxy-egress)" in srv

    inst = (DEPLOY_SERVER / "install.sh").read_text(encoding="utf-8")
    assert "--with-proxy-egress" in inst
    assert ".proxy-egress-on" in inst
    assert "compose.proxy-egress.yaml" in inst

    verify = (ROOT / "tools" / "verify_isolation.sh").read_text(encoding="utf-8")
    assert "--proxy-egress" in verify
    assert ".proxy-egress-on" in verify
    assert "compose.proxy-egress.yaml" in verify
    assert "169.254.169.254" in verify
    assert "pick_egress_ip" in verify and "8.8.8.8" in verify
    assert 'assert_reachable proxy "$EGRESS_IP" "$EGRESS_PORT"' in verify
    assert 'assert_blocked proxy "$EGRESS_IP" "$EGRESS_PORT"' in verify


def test_docs_record_adr_g98():
    decisions = (ROOT / "docs" / "architecture" / "DECISIONS.md").read_text(encoding="utf-8")
    system = (ROOT / "docs" / "architecture" / "01-system.md").read_text(encoding="utf-8")
    assert "G98" in decisions and "compose.proxy-egress.yaml" in decisions
    assert "G98" in system and "compose.proxy-egress.yaml" in system and "init: true" in system


def test_compose_memory_reservations_allocator_tuning_and_elastic_overlay():
    compose = _load_compose()
    services = compose["services"]

    expected_reservations = {
        "postgres": "128m",
        "redis": "32m",
        "api": "128m",
        "beat": "64m",
        "agent": "256m",
        "worker": "192m",
        "proxy": "96m",
        "browser": "256m",
        "browser-worker": "128m",
    }
    for svc, reservation in expected_reservations.items():
        assert services[svc]["mem_reservation"] == reservation, f"{svc} mem_reservation mismatch"

    for svc in ("api", "beat", "agent", "worker", "proxy", "browser-worker"):
        assert services[svc]["environment"]["MALLOC_ARENA_MAX"] == "2", f"{svc} missing MALLOC_ARENA_MAX"

    worker_env = services["worker"]["environment"]
    assert worker_env["GOMEMLIMIT"] == "${AUTOPWN_NUCLEI_GOMEMLIMIT:-1200MiB}"
    assert worker_env["GOGC"] == "${AUTOPWN_GOGC:-50}"

    overlay_path = DEPLOY_SERVER / "compose.elastic-10gb.yaml"
    assert overlay_path.is_file(), "deploy/server/compose.elastic-10gb.yaml must exist"
    overlay = yaml.safe_load(overlay_path.read_text(encoding="utf-8"))
    assert "networks" not in overlay
    expected_elastic = {
        "worker": "2048m",
        "agent": "1536m",
        "browser": "3072m",
        "postgres": "768m",
        "api": "512m",
        "proxy": "512m",
        "browser-worker": "512m",
        "redis": "256m",
        "beat": "256m",
    }
    ov_services = overlay["services"]
    assert set(ov_services.keys()) == set(expected_elastic.keys())
    forbidden = {"networks", "network_mode", "cap_add", "cap_drop", "privileged", "security_opt", "ports", "volumes", "user", "entrypoint"}
    total_mb = 0
    for svc, limit in expected_elastic.items():
        cfg = ov_services[svc]
        assert cfg["mem_limit"] == limit, f"{svc} elastic mem_limit mismatch"
        assert not (forbidden & set(cfg.keys())), f"{svc} elastic overlay must not override isolation/security keys"
        total_mb += int(limit[:-1])
    assert total_mb == 9472 and total_mb <= 10240
    assert ov_services["worker"]["environment"] == {"GOMEMLIMIT": "1600MiB"}


def test_github_pages_workflow_pins_shas_and_website_assets_are_intact():
    wf_path = ROOT / ".github" / "workflows" / "pages.yml"
    assert wf_path.is_file(), ".github/workflows/pages.yml must exist"
    text = wf_path.read_text(encoding="utf-8")
    uses = re.findall(r"uses:\s*([^\s#]+)", text)
    assert uses, "pages.yml must use GitHub Actions"
    for ref in uses:
        assert re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}", ref), f"unpinned action: {ref}"
    assert any(u.startswith("actions/configure-pages@") for u in uses)
    assert any(u.startswith("actions/upload-pages-artifact@") for u in uses)
    assert any(u.startswith("actions/deploy-pages@") for u in uses)

    cfg = yaml.safe_load(text)
    triggers = cfg.get("on") or cfg.get(True) or {}
    assert "push" in triggers and "workflow_dispatch" in triggers

    site_dir = ROOT / "website"
    html = (site_dir / "index.html").read_text(encoding="utf-8")
    css = (site_dir / "styles.css").read_text(encoding="utf-8")
    js = (site_dir / "app.js").read_text(encoding="utf-8")
    assert (site_dir / ".nojekyll").is_file()
    css_no_comments = re.sub(r"/\*.*?\*/", "", css, flags=re.S).lower()
    assert "#000000" not in css_no_comments and "#000;" not in css_no_comments
    assert "AutoPwn-AI" in html and "install.sh" in js
    assert (site_dir / "assets" / "walkthrough-isolated-lab.mp4").is_file()
    assert (site_dir / "assets" / "walkthrough-poster.png").is_file()
    for rel in re.findall(r'["\'](\./assets/[^"\']+)["\']', html + "\n" + js):
        assert (site_dir / rel.removeprefix("./")).is_file(), f"missing website asset: {rel}"

