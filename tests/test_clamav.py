"""N2: /scan/file and /healthz over clamd. A fake clamd by default; CLAMD_TEST_ADDR=host:port uses a real one."""

import asyncio
import hashlib
import os
import re
import socket
import socketserver
import struct
import threading
from pathlib import Path

import pytest
from app import clamd, main
from fastapi.testclient import TestClient

# Split so no file on disk carries the EICAR signature (desktop anti-virus would quarantine it).
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR" + b"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
MACRO_DOC = b"\xd0\xcf\x11\xe0fake OLE2 with a VBA project"
FAKE_LIMIT = 1024 * 1024
REAL = os.environ.get("CLAMD_TEST_ADDR")
fake_only = pytest.mark.skipif(bool(REAL), reason="needs the fake clamd")
client = TestClient(main.app)


class FakeClamd(socketserver.BaseRequestHandler):
    """Enough of clamd's z-commands to check INSTREAM framing end to end."""

    def handle(self):
        stream = self.request.makefile("rb")
        command = b""
        while (byte := stream.read(1)) not in (b"\0", b""):
            command += byte
        if command == b"zVERSION":
            return self.reply(b"ClamAV 1.5.4/27806/Wed Oct 29 03:12:00 2026")
        data, too_large = b"", False
        while size := struct.unpack(">I", stream.read(4))[0]:
            chunk = stream.read(size)
            too_large = too_large or len(data) + size > FAKE_LIMIT
            data = b"" if too_large else data + chunk
        if too_large:
            self.reply(b"INSTREAM size limit exceeded. ERROR")
        elif EICAR in data:
            self.reply(b"stream: Eicar-Test-Signature FOUND")  # clamd 1.5.4's name for it
        elif data.startswith(MACRO_DOC):
            self.reply(b"stream: Heuristics.OLE2.ContainsMacros.VBA FOUND")
        else:
            self.reply(b"stream: OK")

    def reply(self, text: bytes) -> None:
        self.request.sendall(text + b"\0")


class FakeServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


@pytest.fixture(autouse=True)
def clamd_addr(monkeypatch):
    server = None
    if REAL:
        host, port = REAL.rsplit(":", 1)
    else:
        server = FakeServer(("127.0.0.1", 0), FakeClamd)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        host, port = server.server_address
    monkeypatch.setattr(clamd, "HOST", host)
    monkeypatch.setattr(clamd, "PORT", int(port))
    yield
    if server:
        server.shutdown()
        server.server_close()


def post(body: bytes, sha: str | None = None, headers: dict[str, str] | None = None):
    sha = hashlib.sha256(body).hexdigest() if sha is None else sha
    return client.post("/scan/file", content=body, headers={"X-Content-SHA256": sha, **(headers or {})})


def test_eicar_is_infected():
    response = post(EICAR)
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "infected"
    assert "eicar" in body["signature"].lower()
    assert (body["flags"], body["scores"], body["model"]) == ([], {}, "clamav")
    assert set(body["version"]) == {"clamav", "db_version", "db_time"}
    assert isinstance(body["ms"], int)


def test_clean_pdf_is_clean():
    body = post(PDF).json()
    assert (body["verdict"], body["signature"], body["flags"]) == ("clean", None, [])


def test_framing_skips_empty_chunks_and_rejoins_split_input():
    async def chunks():
        for chunk in (EICAR[:20], b"", EICAR[20:]):
            yield chunk

    assert "eicar" in asyncio.run(clamd.scan(chunks())).lower()


@fake_only
def test_macro_office_file_is_clean_but_flagged():
    body = post(MACRO_DOC).json()
    assert (body["verdict"], body["signature"], body["flags"]) == ("clean", None, ["macros"])


@pytest.mark.parametrize("sha", ["", "abc", "A" * 64])
def test_missing_or_malformed_hash_is_400(sha):
    response = post(PDF, sha=sha)
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_hash_mismatch_is_400_even_when_infected():
    response = post(EICAR, sha=hashlib.sha256(PDF).hexdigest())
    assert response.status_code == 400


def test_over_max_upload_bytes_is_413(monkeypatch):
    monkeypatch.setattr(main, "MAX_UPLOAD_BYTES", len(PDF) - 1)
    response = post(PDF)
    assert response.status_code == 413
    assert response.json()["error"] == "payload_too_large"


@fake_only
def test_clamd_stream_limit_is_413():
    assert post(b"\0" * (FAKE_LIMIT + 1)).status_code == 413


def test_node_limit_trips_before_clamds():
    # A real clamd resets the socket at StreamMaxLength, which can turn its 413 into a 503.
    root = Path(__file__).resolve().parent.parent
    node = int(re.search(r'MAX_UPLOAD_BYTES: "(\d+)"', (root / "compose.yaml").read_text()).group(1))
    clamd_mib = int(re.search(r"^StreamMaxLength (\d+)M$", (root / "clamav/clamd.conf").read_text(), re.M).group(1))
    assert node <= clamd_mib * 1024 * 1024


def test_clamd_down_is_a_typed_503(monkeypatch):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
    monkeypatch.setattr(clamd, "HOST", "127.0.0.1")
    monkeypatch.setattr(clamd, "PORT", closed_port)
    response = post(EICAR)
    assert response.status_code == 503
    assert response.json() == {
        "error": "engine_unavailable",
        "message": "The malware scanner is unavailable.",
        "retryable": True,
    }
    health = client.get("/healthz")
    assert (health.status_code, health.json()) == (503, {"ok": False})


def test_clamd_hang_is_a_typed_503(monkeypatch):
    with socket.create_server(("127.0.0.1", 0)) as silent:  # accepts, never answers
        monkeypatch.setattr(clamd, "HOST", "127.0.0.1")
        monkeypatch.setattr(clamd, "PORT", silent.getsockname()[1])
        monkeypatch.setattr(clamd, "SCAN_TIMEOUT_S", 0.5)
        assert post(PDF).status_code == 503


def test_logs_carry_no_content_or_signature(caplog):
    caplog.set_level("INFO", logger="safety-api")
    post(EICAR, headers={"X-Request-Id": "req-1"})
    assert "request_id=req-1 verdict=infected" in caplog.text
    assert "eicar" not in caplog.text.lower()


def test_healthz_reveals_only_ok_without_the_token():
    for headers in ({}, {"Authorization": "Bearer nope"}):
        response = client.get("/healthz", headers=headers)
        assert (response.status_code, response.json()) == (200, {"ok": True})


def test_healthz_with_the_token_adds_signature_age():
    response = client.get("/healthz", headers={"Authorization": "Bearer test-token"})
    details = response.json()["details"]["clamd"]
    assert set(details) == {"clamav", "db_version", "db_time", "db_age_s"}
    assert details["db_age_s"] >= 0


def test_parse_version_handles_a_space_padded_day():
    assert clamd.parse_version("ClamAV 1.5.4/27806/Fri Oct  9 03:12:00 2026") == {
        "clamav": "1.5.4",
        "db_version": "27806",
        "db_time": "2026-10-09T03:12:00Z",
    }


def test_version_without_a_database_is_unavailable():
    with pytest.raises(clamd.ClamdUnavailable):
        clamd.parse_version("ClamAV 1.5.4")
