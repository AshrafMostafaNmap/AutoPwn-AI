"""Server administration commands."""
from __future__ import annotations

import argparse
import sys
from getpass import getpass
from pathlib import Path

from . import __version__
from .settings import Settings


def _data_update(args: argparse.Namespace) -> int:
    from .vulndb import VulnDB
    from .vulndb.feeds import update
    db = VulnDB(Settings.from_env().vulndb)
    done = update(db, nvd_years=args.years, source_dir=args.source, progress=lambda name: print(f"{name} ...", flush=True))
    print(", ".join(f"{name}: {result}" for name, result in done.items()))
    db.close()
    return 1 if any(str(r).startswith("failed") for r in done.values()) else 0


def _data_status(args: argparse.Namespace) -> int:
    from .vulndb import VulnDB
    db = VulnDB(Settings.from_env().vulndb)
    status = db.status()
    print(f"CVEs {status['cve']}, known exploited {status['kev']}, EPSS scores {status['epss']} ({status['path']})")
    db.close()
    return 0


def _ask_password() -> str:
    """The admin password: from AUTOPWN_ADMIN_PASSWORD for an unattended install, else typed twice.
    Never an argument — arguments are visible to other users of the machine."""
    from os import environ
    from_env = environ.get("AUTOPWN_ADMIN_PASSWORD")
    if from_env:
        return from_env
    first = getpass("Password (at least 12 characters): ")
    if first != getpass("Again: "):
        raise SystemExit("the two passwords are different")
    return first


def _init(args: argparse.Namespace) -> int:
    """Make the tables, and the first administrator."""
    from .services import accounts
    core = _core()
    core.db.migrate()
    accounts.make_admin(core, args.admin, _ask_password())
    print(f"administrator '{args.admin}' is ready")
    return 0


def _migrate(args: argparse.Namespace) -> int:
    _core().db.migrate()
    return 0


def _serve(args: argparse.Namespace) -> int:
    """Run the HTTPS API (and the dashboard it serves). Brings the schema up to date first, and
    makes the self-signed certificate on first start."""
    import uvicorn

    from . import tls
    from .api.app import create_app
    settings = Settings.from_env()
    cert, key = tls.ensure_cert(settings)
    core = _core()
    core.db.migrate()
    uvicorn.run(create_app(core), host=settings.host, port=settings.port,
                ssl_certfile=cert, ssl_keyfile=key, log_level="info", proxy_headers=False)
    return 0


def _worker(args: argparse.Namespace) -> int:
    """The scanner worker: the pipeline (queue 'scans') and the agents' tools ('tools', 'interactive')."""
    import os
    os.execvp("celery", ["celery", "-A", "autopwn.worker.app", "worker",
                          "-Q", "scans,tools,interactive", "-n", "worker@%h"])


def _agent(args: argparse.Namespace) -> int:
    """The agent worker + authenticated MCP server (composition root in autopwn.launcher)."""
    from .launcher import agent_runtime
    return agent_runtime.run_agent_and_mcp(Settings.from_env())


def _mcp(args: argparse.Namespace) -> int:
    """Run the authenticated MCP Streamable HTTP server standalone (Tier D)."""
    from .launcher import agent_runtime
    return agent_runtime.serve_mcp(Settings.from_env())


def _beat(args: argparse.Namespace) -> int:
    """The once-a-minute loop (due schedules, expiring risk acceptance, lost scans)."""
    from .worker import beat
    beat.main()
    return 0


def _proxy(args: argparse.Namespace) -> int:
    """The scope-enforcing HTTP proxy (mitmproxy addon, Tier B)."""
    from .proxy import addon
    return addon.run(Settings.from_env())


def _browser_worker(args: argparse.Namespace) -> int:
    """The isolated browser queue consumer (queue 'browser', Tier C)."""
    import os
    concurrency = str(max(1, Settings.from_env().browser_max_concurrent))
    os.execvp("celery", ["celery", "-A", "autopwn.browser.app", "worker",
                          "-Q", "browser", "--pool=threads", "-c", concurrency, "-n", "browser@%h"])


def _reset_password(args: argparse.Namespace) -> int:
    from .services import accounts
    made = accounts.reset_by_name(_core(), args.username)
    print(f"temporary password for {made.user.username}: {made.password}")
    return 0


def _seed_range(args: argparse.Namespace) -> int:
    """Idempotently seed the isolated 172.30.66.0/24 Cyber Range lab for classroom/university setup."""
    from sqlalchemy import select

    from .db.tables import Lab, User
    from .services import labs
    from .services.core import Actor

    core = _core()
    with core.db.session() as s:
        existing = s.scalar(select(Lab).where(Lab.name == args.name))
        if existing is not None:
            print(f"lab '{args.name}' already exists ({existing.id})")
            return 0
        admin_user = s.scalar(select(User).where(User.username == args.admin.strip().lower(), User.active.is_(True)))
        if admin_user is None:
            admin_user = s.scalar(select(User).where(User.role == "admin", User.active.is_(True)).limit(1))
        if admin_user is None:
            raise SystemExit("no active admin user found; run 'autopwn init' first")
        actor = Actor(admin_user.id, admin_user.username, admin_user.role, admin_user.display_name)
    created = labs.create(core, actor, {
        "name": args.name,
        "scope": {"in_scope": ["172.30.66.0/24"], "out_of_scope": []},
        "hosts": {
            "web": "172.30.66.10",
            "ftp": "172.30.66.11",
            "ssh": "172.30.66.12",
            "redis": "172.30.66.13",
            "db": "172.30.66.14",
            "juice-shop": "172.30.66.20",
        },
        "exposure": "isolated",
        "roe": {
            "allowed": ["discovery", "port_scan", "vuln_scan", "web", "validation"],
            "rate": "balanced",
            "notes": "Isolated AutoPwn university cyber range (172.30.66.0/24).",
            "autonomy_mode": "supervised",
            "auto_approve_intrusive": False,
        },
        "authorization": {
            "authorized_by": actor.username,
            "ref": "local-isolated-cyber-range",
        },
    })
    print(f"seeded lab '{created.name}' ({created.id}) for 172.30.66.0/24")
    return 0


def _reset_student_slices(args: argparse.Namespace) -> int:
    """Preview, atomically apply (once), or verify-restore the global student slice reset."""
    import json

    from .services import slices
    from .services.core import Actor

    core = _core()
    actor = Actor("", "cli", "admin", "CLI", kind="system")
    if args.preview:
        prev = slices.preview_global_student_slice_reset(core)
        print(json.dumps({
            "already_completed": prev.already_completed,
            "snapshot_hash": prev.snapshot_hash,
            "total_students": prev.total_students,
            "non_empty_students": prev.non_empty_students,
            "labs": [
                {
                    "lab_id": row.lab_id,
                    "lab_name": row.lab_name,
                    "student_count": row.student_count,
                    "non_empty_count": row.non_empty_count,
                }
                for row in prev.labs
            ],
        }, indent=2))
        return 0
    if args.apply:
        if not args.snapshot_hash or not args.backup:
            print("--apply requires both --snapshot-hash and --backup", file=sys.stderr)
            return 2
        res = slices.apply_global_student_slice_reset(core, actor, args.snapshot_hash, Path(args.backup))
        print(json.dumps({
            "snapshot_hash": res.snapshot_hash,
            "reset_students": res.reset_students,
            "non_empty_cleared": res.non_empty_cleared,
            "labs_affected": res.labs_affected,
            "backup_path": res.backup_path,
            "backup_sha256": res.backup_sha256,
        }, indent=2))
        return 0
    if args.restore:
        res = slices.restore_student_slices_from_backup(
            core, actor, Path(args.restore), allow_overwrite_newer=bool(args.allow_overwrite_newer),
        )
        print(json.dumps({
            "restored": res.restored,
            "unchanged": res.unchanged,
            "skipped": res.skipped,
            "backup_sha256": res.backup_sha256,
        }, indent=2))
        return 0
    print("specify one of --preview, --apply, or --restore", file=sys.stderr)
    return 2


def _core():
    from .services.core import Core
    return Core.open(Settings.from_env())


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="autopwn", description="AutoPwn server administration")
    parser.add_argument("--version", action="version", version=f"autopwn {__version__}")
    commands = parser.add_subparsers(required=True, metavar="command")
    init = commands.add_parser("init", help="make the database and the first administrator")
    init.add_argument("--admin", default="admin", metavar="USERNAME")
    init.set_defaults(run=_init)
    commands.add_parser("migrate", help="bring the database up to date").set_defaults(run=_migrate)
    commands.add_parser("serve", help="run the HTTPS API and dashboard").set_defaults(run=_serve)
    commands.add_parser("worker", help="run the scanner worker").set_defaults(run=_worker)
    commands.add_parser("agent", help="run the agent worker and MCP server").set_defaults(run=_agent)
    commands.add_parser("mcp", help="run the authenticated MCP server standalone").set_defaults(run=_mcp)
    commands.add_parser("beat", help="run the once-a-minute loop").set_defaults(run=_beat)
    commands.add_parser("proxy", help="run the scope-enforcing HTTP proxy").set_defaults(run=_proxy)
    commands.add_parser("browser-worker", help="run the isolated browser queue worker").set_defaults(run=_browser_worker)
    reset = commands.add_parser("reset-password", help="give an account a new temporary password")
    reset.add_argument("username")
    reset.set_defaults(run=_reset_password)
    seed = commands.add_parser("seed-range", help="idempotently seed the isolated 172.30.66.0/24 cyber-range lab")
    seed.add_argument("--admin", default="admin", metavar="USERNAME")
    seed.add_argument("--name", default="Cyber Range", metavar="LAB_NAME")
    seed.set_defaults(run=_seed_range)
    reset_slices = commands.add_parser(
        "reset-student-slices",
        help="one-time audited reset (or verified restore) of all student slices across labs",
    )
    mode = reset_slices.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preview", action="store_true", help="list affected student memberships and snapshot hash")
    mode.add_argument("--apply", action="store_true", help="apply one-time reset (requires --snapshot-hash and --backup)")
    mode.add_argument("--restore", metavar="BACKUP_JSON", help="restore student slices from a verified backup file")
    reset_slices.add_argument("--snapshot-hash", default="", help="64-char SHA-256 snapshot hash from --preview")
    reset_slices.add_argument("--backup", default="", help="path to write mode-0600 pre-reset backup JSON")
    reset_slices.add_argument("--allow-overwrite-newer", action="store_true", help="overwrite non-empty slices on restore")
    reset_slices.set_defaults(run=_reset_student_slices)
    data = commands.add_parser("data", help="offline vulnerability data (NVD, CISA KEV, EPSS)")
    actions = data.add_subparsers(required=True, metavar="action")
    update = actions.add_parser("update", help="download the feeds, or import them from a folder")
    update.add_argument("--years", type=int, nargs="+", help="NVD years (default: all)")
    update.add_argument("--from", dest="source", type=Path, metavar="FOLDER", help="read the feed files from here, offline")
    update.set_defaults(run=_data_update)
    actions.add_parser("status", help="what is loaded").set_defaults(run=_data_status)
    return parser


def main(argv: list[str] | None = None) -> int:
    from .services.errors import ServiceError
    args = _parser().parse_args(argv)
    try:
        return args.run(args)
    except ServiceError as e:
        print(e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
