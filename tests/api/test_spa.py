"""The dashboard single-page app served from the same origin as /api (autopwn.api.app)."""
from __future__ import annotations

import dataclasses

import pytest
from fastapi.testclient import TestClient

from autopwn.api.app import create_app


def _app_with_web(world, web_dir):
    core = dataclasses.replace(world.core, settings=dataclasses.replace(world.core.settings, web_dir=str(web_dir)))
    return create_app(core)


@pytest.fixture
def web(tmp_path):
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text("<!doctype html><title>AutoPwn</title><div id=root></div>", encoding="utf-8")
    (tmp_path / "assets" / "app.js").write_text("console.log('app')", encoding="utf-8")
    return tmp_path


def test_api_only_when_no_web_dir(world):
    c = TestClient(create_app(world.core), base_url="https://testserver", raise_server_exceptions=False)
    assert c.get("/api/health").status_code == 200
    assert c.get("/").status_code == 404                 # nothing served at the root


def test_spa_is_served_and_api_wins(world, web):
    c = TestClient(_app_with_web(world, web), base_url="https://testserver", raise_server_exceptions=False)

    assert "AutoPwn" in c.get("/").text                  # index at the root
    assert "AutoPwn" in c.get("/labs/anything").text     # unknown path falls back to the SPA router
    assert c.get("/assets/app.js").text == "console.log('app')"

    assert c.get("/api/health").status_code == 200       # a real API route still answers
    r = c.get("/api/does-not-exist")
    assert r.status_code == 404 and "AutoPwn" not in r.text   # a missing API route is a 404, not the page
