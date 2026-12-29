"""The real queue, with a real Redis and a real worker process (T8.5)."""
from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

from autopwn.db import Database
from autopwn.db.tables import Lab, ScanRow, User
from autopwn.services.queue import SCAN, CeleryQueue, celery_app


def test_a_message_is_kept_until_the_work_is_done():
    conf = celery_app("redis://localhost/0").conf
    assert conf.task_acks_late and conf.task_reject_on_worker_lost and conf.worker_prefetch_multiplier == 1
    assert conf.broker_transport_options["visibility_timeout"] >= 6 * 3600 and conf.accept_content == ["json"]


@pytest.mark.redis
def test_a_worker_takes_a_scan_from_the_queue(tmp_path):
    url = os.environ["AUTOPWN_TEST_REDIS"].rsplit("/", 1)[0] + "/9"
    db = Database.open(tmp_path / "autopwn.db", migrate=True)
    with db.session() as s:
        s.add(User(id="sam", username="sam", role="supervisor", password_hash="h", active=False))
        s.flush()
        s.add(Lab(id="web", name="web", owner_id="sam"))
        s.flush()
        s.add(ScanRow(id="s1", lab_id="web", requested_by="sam"))
    env = {**os.environ, "AUTOPWN_DATA_DIR": str(tmp_path), "AUTOPWN_REDIS_URL": url, "AUTOPWN_DATABASE_URL": ""}
    worker = subprocess.Popen([sys.executable, "-m", "celery", "-A", "autopwn.worker.app", "worker", "-Q", "scans", "--loglevel", "WARNING"],
                              env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        CeleryQueue(url).send(SCAN, "s1", queue="scans")
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            with db.session() as s:
                row = s.get(ScanRow, "s1")
                if row.finished_at:
                    break
            time.sleep(0.3)
    finally:
        worker.terminate()
        worker.wait(20)
    assert row.status == "failed" and "not active" in row.error         # the account is disabled, so no scanner ran
