"""Tier 3 through the gateway: the corpus, sent with its recognisers (Decision #345 (d)), against the live analyzer."""

import json
import os
import secrets
import shutil
import subprocess
from pathlib import Path

import httpx2 as httpx
import pytest

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parent.parent
CORPUS = json.loads((ROOT / "tests" / "fixtures" / "pii_corpus.json").read_text(encoding="utf-8"))
TOKEN = secrets.token_hex(32)
AUTH = {"Authorization": f"Bearer {TOKEN}"}
# Presidio's own keys; anything else could carry text back.
RESULT_KEYS = {"entity_type", "start", "end", "score", "analysis_explanation", "recognition_metadata"}


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    if not shutil.which("docker"):
        pytest.skip("Docker is not available")
    env_file = tmp_path_factory.mktemp("node") / ".env.safety"
    env_file.write_text(f"SAFETY_NODE_TOKEN={TOKEN}\nSAFETY_NODE_BIND_IP=127.0.0.1\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("SAFETY_NODE_")}  # shell values beat --env-file
    # shortcut: one stack per module, as test_gateway.py does; fold into a session fixture with N5's CI.
    base = ["docker", "compose", "-p", "projective-safety-presidio", "--env-file", str(env_file)]
    services = ["gateway", "safety-api", "presidio-analyzer", "presidio-anonymizer"]  # ClamAV is not needed

    def run(*args: str) -> None:
        # Docker writes UTF-8; text=True would decode it with the Windows locale and fail in a reader thread.
        subprocess.run([*base, *args], cwd=ROOT, env=env, check=True, capture_output=True, encoding="utf-8")

    run("up", "-d", "--build", "--no-deps", "--wait", "--wait-timeout", "600", *services)
    with httpx.Client(base_url="http://127.0.0.1:8443", timeout=30) as c:
        yield c
    run("down")


def analyze(client: httpx.Client, text: str) -> httpx.Response:
    response = client.post("/presidio/analyzer/analyze", json={**CORPUS["request"], "text": text}, headers=AUTH)
    assert response.status_code == 200, response.text
    return response


@pytest.mark.parametrize("case", CORPUS["positive"], ids=lambda c: c["text"][:40])
def test_positive_case_scores_as_expected_and_never_echoes_text(client, case):
    response = analyze(client, case["text"])
    best: dict[str, float] = {}
    for finding in response.json():
        assert set(finding) <= RESULT_KEYS
        assert finding.get("analysis_explanation") is None
        assert case["text"][finding["start"] : finding["end"]] not in response.text
        best[finding["entity_type"]] = max(best.get(finding["entity_type"], 0), finding["score"])
    for entity, floor in case["expect"].items():
        assert best.get(entity, 0) >= floor, f"{entity} {best}"


@pytest.mark.parametrize("text", CORPUS["negative"], ids=lambda t: t[:40])
def test_negative_case_finds_nothing(client, text):
    assert analyze(client, text).json() == []


def test_anonymizer_replaces_every_span(client):
    text = "email me, hannah at gmail dot com"
    body = {
        "text": text,
        "analyzer_results": analyze(client, text).json(),
        "anonymizers": {"DEFAULT": {"type": "replace", "new_value": "[contact hidden]"}},
    }
    response = client.post("/presidio/anonymizer/anonymize", json=body, headers=AUTH)
    assert response.status_code == 200, response.text
    assert response.json()["text"] == "email me, [contact hidden]"
    assert "gmail" not in response.text
