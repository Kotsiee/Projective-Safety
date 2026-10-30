import importlib

import pytest
from app import auth
from app.main import app
from fastapi.testclient import TestClient

client = TestClient(app)
UNAUTHORIZED = {"error": "unauthorized", "message": "Missing or invalid bearer token.", "retryable": False}


@pytest.mark.parametrize(
    "header",
    [None, "", "Bearer ", "Bearer wrong", "Bearer test-toke", "Bearer test-token ", "bearer test-token", "test-token"],
)
def test_auth_refuses_anything_but_the_exact_bearer(header):
    response = client.get("/auth", headers={} if header is None else {"Authorization": header})
    assert response.status_code == 401
    assert response.json() == UNAUTHORIZED


def test_auth_accepts_the_token():
    assert client.get("/auth", headers={"Authorization": "Bearer test-token"}).status_code == 204


def test_refuses_to_start_with_an_empty_token(monkeypatch):
    monkeypatch.setenv("SAFETY_NODE_TOKEN", "")
    with pytest.raises(RuntimeError):
        importlib.reload(auth)
    monkeypatch.setenv("SAFETY_NODE_TOKEN", "test-token")
    importlib.reload(auth)
