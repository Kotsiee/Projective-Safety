"""Live gateway tests: bring the compose stack up, then probe it over HTTP and from Docker networks."""

import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
from pathlib import Path

import httpx2 as httpx
import pytest
import yaml

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parent.parent
PROJECT = "projective-safety-it"
TOKEN = secrets.token_hex(32)
AUTH = {"Authorization": f"Bearer {TOKEN}"}
LIMITS = yaml.safe_load((ROOT / "contract" / "openapi.yaml").read_text(encoding="utf-8"))["x-gateway"]
PROTECTED = list(LIMITS)
STREAMED = ["/scan/large"]  # takes a chunked body, and its 2 GiB limit is too large to send in a test
SIZED = [path for path in PROTECTED if path not in STREAMED]


def typed(code: str, message: str, retryable: bool = False) -> dict:
    return {"error": code, "message": message, "retryable": retryable}


@pytest.fixture(scope="module")
def compose(tmp_path_factory):
    if not shutil.which("docker"):
        pytest.skip("Docker is not available")
    # Another run's `up` would recreate this stack with its own token and its `down` would tear it down.
    # shortcut: check-then-up isn't atomic; two runs starting within the same second can still collide.
    with socket.socket() as probe:
        probe.settimeout(3)
        if probe.connect_ex(("127.0.0.1", 8443)) == 0:
            pytest.fail(
                "127.0.0.1:8443 is already in use (another test run or a dev stack?). "
                f"Stop it first, e.g. `docker compose -p {PROJECT} down`."
            )
    env_file = tmp_path_factory.mktemp("node") / ".env.safety"
    env_file.write_text(f"SAFETY_NODE_TOKEN={TOKEN}\nSAFETY_NODE_BIND_IP=127.0.0.1\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("SAFETY_NODE_")}  # shell values beat --env-file
    base = ["docker", "compose", "-p", PROJECT, "--env-file", str(env_file)]

    def run(*args: str) -> str:
        # encoding, not text=True: Docker writes UTF-8, and text=True decodes as cp1252 on Windows.
        return subprocess.run(
            [*base, *args], cwd=ROOT, env=env, check=True, capture_output=True, encoding="utf-8"
        ).stdout

    run("up", "-d", "--build", "--wait", "--wait-timeout", "900")
    yield run
    run("down")


@pytest.fixture(scope="module")
def client(compose):
    with httpx.Client(base_url="http://127.0.0.1:8443", timeout=60) as c:
        yield c


def test_healthz_is_open_and_reveals_only_ok(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"ok": True}
    assert "server" not in response.headers


def test_healthz_answers_only_get_without_a_token(client):
    assert client.post("/healthz").status_code == 401


# No trailing-space case: clients refuse to send one and servers trim it (test_auth covers /auth directly).
@pytest.mark.parametrize("path", PROTECTED)
@pytest.mark.parametrize(
    "header", [None, "Bearer", "Bearer wrong", f"Bearer {TOKEN[:-1]}", f"Bearer {TOKEN}x", f"Basic {TOKEN}"]
)
def test_missing_or_wrong_token_gets_401(client, path, header):
    response = client.post(path, headers={} if header is None else {"Authorization": header})
    assert response.status_code == 401
    assert response.json() == typed("unauthorized", "Missing or invalid bearer token.")
    assert "server" not in response.headers


def test_the_auth_check_itself_is_not_routable(client):
    response = client.get("/auth", headers=AUTH)
    assert response.status_code == 404
    assert response.json() == typed("invalid_request", "Unknown route.")


@pytest.mark.parametrize("path", SIZED)
def test_oversized_body_gets_413(client, path):
    response = client.post(path, headers=AUTH, content=b"\0" * (LIMITS[path]["body_limit_bytes"] + 1))
    assert response.status_code == 413
    assert response.json() == typed("payload_too_large", "The body exceeds the route limit.")


@pytest.mark.parametrize("path", SIZED)
def test_body_at_the_limit_passes_the_gateway(client, path):
    response = client.post(path, headers=AUTH, content=b"\0" * LIMITS[path]["body_limit_bytes"])
    assert response.status_code != 413


@pytest.mark.parametrize("path", SIZED)
def test_a_body_without_content_length_gets_411(client, path):
    response = client.post(path, headers=AUTH, content=iter([b"{}"]))  # an iterator is sent chunked
    assert response.status_code == 411
    assert response.json() == typed("invalid_request", "Content-Length is required.")


def test_scan_large_takes_a_chunked_body(client):
    body = b"%PDF-1.4\n%%EOF\n" * 4096
    headers = {**AUTH, "X-Content-SHA256": hashlib.sha256(body).hexdigest()}
    chunks = iter([body[i : i + 8192] for i in range(0, len(body), 8192)])  # sent chunked, no length
    response = client.post("/scan/large", headers=headers, content=chunks)
    assert response.status_code == 200
    assert response.json()["verdict"] == "clean"


def test_auth_runs_before_the_body_limit(client):
    response = client.post("/scan/file", content=b"\0" * (LIMITS["/scan/file"]["body_limit_bytes"] + 1))
    assert response.status_code == 401


def test_a_stalled_engine_times_out_to_a_typed_503(compose, client):
    compose("pause", "presidio-analyzer")
    try:
        response = client.post("/presidio/analyzer/analyze", headers=AUTH, json={"text": "hi", "language": "en"})
    finally:
        compose("unpause", "presidio-analyzer")
    assert response.status_code == 503
    assert response.json() == typed("engine_unavailable", "An engine is unavailable.", retryable=True)
    timeout = LIMITS["/presidio/analyzer/analyze"]["timeout_seconds"]
    assert timeout <= response.elapsed.total_seconds() < timeout + 5


def test_only_the_gateway_publishes_a_port(compose):
    containers = [json.loads(line) for line in compose("ps", "--format", "json").splitlines()]
    ports = {(c["Service"], p["PublishedPort"]) for c in containers for p in c["Publishers"] or []}
    published = {(service, port) for service, port in ports if port}
    assert published == {("gateway", 8443)}


@pytest.mark.parametrize(("service", "port"), [("presidio-analyzer", 3000), ("clamav", 3310), ("safety-api", 8080)])
def test_engines_are_unreachable_from_outside_the_internal_network(compose, service, port):
    image = json.loads(compose("config", "--format", "json"))["services"]["gateway"]["image"]
    container = compose("ps", "-q", service).strip()
    networks = subprocess.run(
        ["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", container],
        check=True,
        capture_output=True,
        encoding="utf-8",
    ).stdout
    ip = json.loads(networks)[f"{PROJECT}_safety_internal"]["IPAddress"]

    def connects_from(network: str) -> bool:
        probe = ["docker", "run", "--rm", "--network", network, "--entrypoint", "nc", image, "-w", "2", ip, str(port)]
        return subprocess.run(probe, stdin=subprocess.DEVNULL, capture_output=True).returncode == 0

    assert connects_from(f"{PROJECT}_safety_internal")  # control: the probe works where the engine should answer
    assert not connects_from(f"{PROJECT}_edge")  # the gateway's host-facing network
