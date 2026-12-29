from __future__ import annotations

from pathlib import Path

import pytest

from autopwn.settings import Settings, redacted


def test_environment_is_the_only_source():
    s = Settings.from_env({"AUTOPWN_PORT": "9000", "AUTOPWN_DATA_DIR": "/srv/x", "AUTOPWN_REDIS_URL": "redis://r"})
    assert (s.port, s.data_dir, s.redis_url) == (9000, Path("/srv/x"), "redis://r")
    assert Settings.from_env({"AUTOPWN_PORT": ""}).port == 8443


def test_a_bad_number_names_the_variable():
    with pytest.raises(ValueError, match="AUTOPWN_PORT"):
        Settings.from_env({"AUTOPWN_PORT": "abc"})


def test_secret_is_made_once_and_private(tmp_path):
    s = Settings(data_dir=tmp_path / "d")
    first = s.signing_secret()
    assert len(first) >= 32 and s.signing_secret() == first
    assert (tmp_path / "d" / "secret.key").stat().st_mode & 0o077 == 0


def test_short_secret_is_refused(tmp_path):
    with pytest.raises(ValueError, match="32 characters"):
        Settings(data_dir=tmp_path, secret="short").signing_secret()


def test_secrets_stay_out_of_repr_and_logs():
    s = Settings(secret="s" * 40, database_url="postgresql://u:hunter2@h/db", redis_url="redis://:pw@h")
    assert "s" * 40 not in repr(s) and "hunter2" not in repr(s) and "pw@" not in repr(s)
    assert redacted("postgresql://u:hunter2@h:5432/db") == "postgresql://u:***@h:5432/db"
    assert redacted("redis://h") == "redis://h"


def test_evidence_dir_path_defaults_under_data_dir_and_respects_override():
    s_default = Settings(data_dir=Path("/srv/autopwn"))
    assert s_default.evidence_dir_path == Path("/srv/autopwn/evidence")
    s_override = Settings.from_env({"AUTOPWN_DATA_DIR": "/srv/autopwn", "AUTOPWN_EVIDENCE_DIR": "/mnt/ev"})
    assert s_override.evidence_dir_path == Path("/mnt/ev")
