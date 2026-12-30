"""Unit tests for U4 universal university installer helpers, doctor CLI, and release packer."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ROOT_INSTALL_SH = ROOT / "install.sh"
INSTALL_SH = ROOT / "deploy" / "server" / "install.sh"
SERVER_CLI = ROOT / "deploy" / "server" / "autopwn-server"
PACK_SH = ROOT / "tools" / "pack_release.sh"

HAS_BASH = shutil.which("bash") is not None


@pytest.mark.skipif(not HAS_BASH, reason="bash not available")
@pytest.mark.parametrize("script", [ROOT_INSTALL_SH, INSTALL_SH, SERVER_CLI, PACK_SH])
def test_shell_scripts_have_valid_syntax_and_lf_endings(script: Path):
    raw = script.read_bytes()
    assert b"\r\n" not in raw, f"{script.name} must use LF line endings"
    res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


def test_installer_never_modifies_netplan():
    text = INSTALL_SH.read_text(encoding="utf-8")
    assert "/etc/netplan" not in text
    for flag in (
        "--domain", "--tls-cert", "--tls-key", "--offline-images", "--open-firewall",
        "--repair", "--non-interactive", "--profile", "--seed-lab", "--elastic-10gb",
        "--autostart", "--image-tag", "--no-prebuilt",
    ):
        assert flag in text


@pytest.mark.skipif(not HAS_BASH, reason="bash not available")
def test_discover_base_images_parses_multistage_dockerfile_and_compose():
    cmd = (
        f"AUTOPWN_INSTALL_LIB_ONLY=1 source '{INSTALL_SH.as_posix()}' && "
        f"discover_base_images '{(ROOT / 'deploy' / 'server').as_posix()}' 1 0"
    )
    res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    imgs = set(res.stdout.splitlines())
    assert {
        "node:26-bookworm-slim",
        "debian:bookworm-slim",
        "python:3.13-slim-bookworm",
        "postgres:16.16-alpine",
        "redis:7.4.11-alpine",
    } <= imgs
    assert not (imgs & {"web", "tools", "runtime"})


@pytest.mark.skipif(not HAS_BASH, reason="bash not available")
def test_merge_daemon_json_preserves_existing_keys_and_is_idempotent(tmp_path: Path):
    target = tmp_path / "daemon.json"
    target.write_text(json.dumps({"registry-mirrors": ["https://mirror.univ.edu"], "data-root": "/srv/docker"}), encoding="utf-8")

    cmd = f"AUTOPWN_INSTALL_LIB_ONLY=1 source '{INSTALL_SH.as_posix()}' && merge_daemon_json '{target.as_posix()}' 1440"
    first = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
    assert first.returncode == 0, first.stderr
    assert first.stdout.strip() == "changed"
    assert Path(str(target) + ".bak").is_file()

    merged = json.loads(target.read_text(encoding="utf-8"))
    assert merged["registry-mirrors"] == ["https://mirror.univ.edu"]
    assert merged["data-root"] == "/srv/docker"
    assert merged["mtu"] == 1440
    assert merged["default-network-opts"]["bridge"]["com.docker.network.driver.mtu"] == "1440"
    assert merged["log-driver"] == "json-file"

    second = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
    assert second.returncode == 0 and second.stdout.strip() == "unchanged"


@pytest.mark.skipif(not HAS_BASH, reason="bash not available")
def test_build_mcp_hosts_merges_domain_and_ip_without_duplicates():
    cmd = (
        f"AUTOPWN_INSTALL_LIB_ONLY=1 source '{INSTALL_SH.as_posix()}' && "
        "build_mcp_hosts '127.0.0.1:8444,custom.local:8444' 8444 10.20.30.40 autopwn.univ.edu"
    )
    res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    hosts = res.stdout.strip().split(",")
    assert hosts == ["127.0.0.1:8444", "custom.local:8444", "localhost:8444", "10.20.30.40:8444", "autopwn.univ.edu:8444"]


def test_autopwn_server_uses_stop_for_execstop_and_safe_lab_off():
    text = SERVER_CLI.read_text(encoding="utf-8")
    assert "ExecStop=${HERE}/autopwn-server stop" in text
    assert "stop)           compose stop ;;" in text or "stop) " in text
    assert "lab off" not in text or "web ftp ssh lab-redis db juice-shop" in text
    assert "down --remove-orphans" not in text


def test_pack_release_includes_worker_juice_shop_and_alpine():
    text = PACK_SH.read_text(encoding="utf-8")
    assert "autopwn-worker:latest" in text
    assert "bkimminich/juice-shop:v18.0.0" in text
    assert "alpine:3.20" in text
    assert "postgres:16.16-alpine" in text
    assert "redis:7.4.11-alpine" in text
    assert "status --porcelain" in text


def test_backup_uses_project_name_and_verifies_archives():
    text = SERVER_CLI.read_text(encoding="utf-8")
    assert "autopwn_autopwn_" not in text
    assert "COMPOSE_PROJECT_NAME" in text or "project_name" in text
    assert "gzip -t" in text
    assert "tar -tzf" in text
    assert "--encrypt" in text
    assert "--keep" in text
    usage_line = next(line for line in text.splitlines() if "commands:" in line)
    for cmd_name in ("stop", "boot", "install-autostart", "upgrade", "uninstall", "elastic"):
        assert cmd_name in usage_line, f"fallback usage missing {cmd_name}"
    assert ".elastic-10gb-on" in text
    assert "compose.elastic-10gb.yaml" in text
    assert 'readlink -f "${BASH_SOURCE[0]}"' in text


@pytest.mark.skipif(not HAS_BASH, reason="bash not available")
def test_autopwn_server_resolves_symlink_target_directory(tmp_path: Path):
    fake_repo = tmp_path / "repo"
    server_dir = fake_repo / "deploy" / "server"
    server_dir.mkdir(parents=True)
    script_copy = server_dir / "autopwn-server"
    script_copy.write_text(SERVER_CLI.read_text(encoding="utf-8"), encoding="utf-8")
    script_copy.chmod(0o755)
    (server_dir / "compose.yaml").write_text("services: {}\n", encoding="utf-8")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    symlink_path = bin_dir / "autopwn-server"
    symlink_path.symlink_to(script_copy)

    # Stub docker so compose calls print the resolved working directory without invoking a daemon.
    docker_stub = bin_dir / "docker"
    docker_stub.write_text(
        "#!/usr/bin/env bash\n"
        "if [ \"${1:-}\" = info ]; then exit 0; fi\n"
        "printf 'PWD=%s ARGS=%s\\n' \"$PWD\" \"$*\"\n",
        encoding="utf-8",
    )
    docker_stub.chmod(0o755)

    res = subprocess.run(
        [str(symlink_path), "status"],
        cwd=str(tmp_path),
        env={"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path)},
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr
    assert f"PWD={server_dir.resolve()}" in res.stdout
    assert "compose -f compose.yaml ps" in res.stdout


@pytest.mark.skipif(not HAS_BASH, reason="bash not available")
def test_backup_encrypt_fails_fast_without_passphrase_and_cleans_plaintext_on_error(tmp_path: Path):
    fake_repo = tmp_path / "repo"
    server_dir = fake_repo / "deploy" / "server"
    server_dir.mkdir(parents=True)
    script_copy = server_dir / "autopwn-server"
    script_copy.write_text(SERVER_CLI.read_text(encoding="utf-8"), encoding="utf-8")
    script_copy.chmod(0o755)
    (server_dir / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    (server_dir / ".env").write_text("COMPOSE_PROJECT_NAME=autopwntest\n", encoding="utf-8")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker_log = tmp_path / "docker.log"
    docker_stub = bin_dir / "docker"
    docker_stub.write_text(
        "#!/usr/bin/env bash\n"
        f"echo \"$*\" >> '{docker_log}'\n"
        "if [ \"${1:-}\" = info ]; then exit 0; fi\n"
        "if [ \"${1:-}\" = compose ] && printf '%s' \"$*\" | grep -q pg_dump; then\n"
        "  printf 'CREATE TABLE t(id int);\\n'\n"
        "  exit 0\n"
        "fi\n"
        "if [ \"${1:-}\" = run ]; then\n"
        "  tmpd=$(mktemp -d); mkdir -p \"$tmpd/llm\"; echo ok > \"$tmpd/llm/x\"; tar -czf - -C \"$tmpd\" llm; rm -rf \"$tmpd\"\n"
        "  exit 0\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    docker_stub.chmod(0o755)

    # 1. Missing AUTOPWN_BACKUP_PASSPHRASE fails fast BEFORE touching dest or calling pg_dump.
    out_missing = tmp_path / "backup-missing-pass"
    res_missing = subprocess.run(
        [str(script_copy), "backup", str(out_missing), "--encrypt"],
        cwd=str(tmp_path),
        env={"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path)},
        capture_output=True,
        text=True,
    )
    assert res_missing.returncode == 2
    assert "AUTOPWN_BACKUP_PASSPHRASE is required" in res_missing.stderr
    assert not out_missing.exists()
    assert not docker_log.exists() or "pg_dump" not in docker_log.read_text(encoding="utf-8")

    # 2. Failed openssl mid-encryption cleans up all plaintext dumps and .env.
    bad_openssl = bin_dir / "openssl"
    bad_openssl.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
    bad_openssl.chmod(0o755)
    out_fail = tmp_path / "backup-enc-fail"
    res_fail = subprocess.run(
        [str(script_copy), "backup", str(out_fail), "--encrypt"],
        cwd=str(tmp_path),
        env={
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "HOME": str(tmp_path),
            "AUTOPWN_BACKUP_PASSPHRASE": "test-passphrase-1234",
        },
        capture_output=True,
        text=True,
    )
    assert res_fail.returncode != 0
    for plain in ("autopwn.sql.gz", "autopwn_data.tar.gz", ".env"):
        assert not (out_fail / plain).exists(), f"plaintext {plain} leaked after encryption error"

    # 3. Real openssl encrypted backup + SHA256SUMS + decrypt roundtrip succeeds cleanly.
    bad_openssl.unlink()
    out_ok = tmp_path / "backup-enc-ok"
    res_ok = subprocess.run(
        [str(script_copy), "backup", str(out_ok), "--encrypt"],
        cwd=str(tmp_path),
        env={
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "HOME": str(tmp_path),
            "AUTOPWN_BACKUP_PASSPHRASE": "test-passphrase-1234",
        },
        capture_output=True,
        text=True,
    )
    assert res_ok.returncode == 0, res_ok.stderr
    for enc_name in ("autopwn.sql.gz.enc", "autopwn_data.tar.gz.enc", ".env.enc"):
        assert (out_ok / enc_name).is_file()
        assert not (out_ok / enc_name.removesuffix(".enc")).exists()
    verify = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=str(out_ok), capture_output=True, text=True)
    assert verify.returncode == 0, verify.stderr
    # Decrypt SQL dump and confirm synthetic SQL roundtripped intact.
    dec = subprocess.run(
        [
            "bash", "-c",
            "openssl enc -d -aes-256-cbc -pbkdf2 -pass env:AUTOPWN_BACKUP_PASSPHRASE "
            f"-in '{(out_ok / 'autopwn.sql.gz.enc').as_posix()}' | gunzip -c",
        ],
        env={"PATH": "/usr/bin:/bin", "AUTOPWN_BACKUP_PASSPHRASE": "test-passphrase-1234"},
        capture_output=True,
        text=True,
    )
    assert dec.returncode == 0, dec.stderr
    assert "CREATE TABLE t(id int);" in dec.stdout


@pytest.mark.skipif(not HAS_BASH, reason="bash not available")
def test_pack_release_rejects_incomplete_offline_image_set(tmp_path: Path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    # Stub docker that claims only postgres is present, missing autopwn-server & others.
    docker_stub = bin_dir / "docker"
    docker_stub.write_text(
        "#!/usr/bin/env bash\n"
        "if [ \"${1:-}\" = info ]; then exit 0; fi\n"
        "if [ \"${1:-}\" = image ] && [ \"${2:-}\" = inspect ]; then\n"
        "  [ \"${3:-}\" = 'postgres:16.16-alpine' ] && exit 0 || exit 1\n"
        "fi\n"
        "exit 1\n",
        encoding="utf-8",
    )
    docker_stub.chmod(0o755)

    out_dir = tmp_path / "release-incomplete"
    res = subprocess.run(
        ["bash", str(PACK_SH), str(out_dir), "--profile", "university"],
        cwd=str(ROOT),
        env={"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path)},
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "incomplete offline image set" in res.stderr
    assert "autopwn-server:latest" in res.stderr
    assert not (out_dir / "images.tar.gz").exists()
    assert not (out_dir / "SHA256SUMS").exists()


@pytest.mark.skipif(not HAS_BASH, reason="bash not available")
def test_apply_profile_defaults_and_root_resolve_dir():
    cmd = (
        f"AUTOPWN_INSTALL_LIB_ONLY=1 source '{INSTALL_SH.as_posix()}' && "
        "WITH_LAB=0; WITH_PROXY=0; apply_profile_defaults university && echo \"uni:$WITH_LAB:$WITH_PROXY\" && "
        "WITH_LAB=0; WITH_PROXY=0; apply_profile_defaults team && echo \"team:$WITH_LAB:$WITH_PROXY\" && "
        "WITH_LAB=0; WITH_PROXY=0; apply_profile_defaults core && echo \"core:$WITH_LAB:$WITH_PROXY\""
    )
    res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    assert res.stdout.splitlines() == ["uni:1:1", "team:0:1", "core:0:0"]

    bad = subprocess.run(
        ["bash", "-c", f"AUTOPWN_INSTALL_LIB_ONLY=1 source '{INSTALL_SH.as_posix()}' && apply_profile_defaults bogus"],
        capture_output=True,
        text=True,
    )
    assert bad.returncode != 0

    root_res = subprocess.run(
        ["bash", "-c", f"AUTOPWN_INSTALL_LIB_ONLY=1 source '{ROOT_INSTALL_SH.as_posix()}' && resolve_install_dir /srv/autopwn"],
        capture_output=True,
        text=True,
    )
    assert root_res.returncode == 0 and root_res.stdout.strip() == "/srv/autopwn"


def test_cli_seed_range_is_idempotent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]):
    from autopwn import cli

    db_path = tmp_path / "seed.db"
    monkeypatch.setenv("AUTOPWN_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("AUTOPWN_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AUTOPWN_SECRET", "s" * 40)
    monkeypatch.setenv("AUTOPWN_ADMIN_PASSWORD", "LongEnoughPass!123")

    assert cli.main(["init", "--admin", "admin"]) == 0
    assert cli.main(["seed-range", "--admin", "admin"]) == 0
    out1 = capsys.readouterr().out
    assert "seeded lab 'Cyber Range'" in out1

    assert cli.main(["seed-range", "--admin", "admin"]) == 0
    out2 = capsys.readouterr().out
    assert "already exists" in out2
