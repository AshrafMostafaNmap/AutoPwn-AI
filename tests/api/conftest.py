"""A client per user, over HTTPS so the refresh cookie works."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from autopwn.api.app import create_app
from tests.world import PASSWORD


@pytest.fixture
def app(world):
    return create_app(world.core)


@pytest.fixture
def anyone(app):
    return TestClient(app, base_url="https://testserver", raise_server_exceptions=False)


@pytest.fixture
def client(app):
    """client("ana"): signed in as that user, the same client every time."""
    signed_in = {}

    def make(username: str) -> TestClient:
        if username not in signed_in:
            c = TestClient(app, base_url="https://testserver", raise_server_exceptions=False)
            answer = c.post("/api/auth/login", json={"username": username, "password": PASSWORD})
            assert answer.status_code == 200, answer.text
            c.headers["Authorization"] = f"Bearer {answer.json()['access_token']}"
            signed_in[username] = c
        return signed_in[username]
    return make
