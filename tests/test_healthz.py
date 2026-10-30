from app.main import app
from fastapi.testclient import TestClient


def test_healthz_reveals_only_ok():
    response = TestClient(app).get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"ok": True}
