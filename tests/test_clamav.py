"""N2: /scan/file, /scan/large and /healthz over clamd. A fake clamd unless CLAMD_TEST_ADDR=host:port is set."""

import asyncio
import fcntl
import hashlib
import os
import re
import socket
import socketserver
import struct
import threading
from pathlib import Path

import pytest
import yaml
from app import clamd, main
from fastapi.testclient import TestClient

# Split so no file on disk carries the EICAR signature (desktop anti-virus would quarantine it).
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR" + b"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
MACRO_DOC = b"\xd0\xcf\x11\xe0fake OLE2 with a VBA project"
BOMB = b"PK\x03\x04fake archive past MaxScanSize"
FAKE_LIMIT = 1024 * 1024


def _zipcrypto(plain: bytes, password: bytes, check: int) -> bytes:
    """Traditional PKWARE encryption (APPNOTE 6.1): a 12-byte header whose last byte is `check`, then the data."""
    table = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        table.append(c)
    keys = [0x12345678, 0x23456789, 0x34567890]

    def crc(value: int, byte: int) -> int:
        return table[(value ^ byte) & 0xFF] ^ (value >> 8)

    def update(byte: int) -> None:
        keys[0] = crc(keys[0], byte)
        keys[1] = ((keys[1] + (keys[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        keys[2] = crc(keys[2], keys[1] >> 24)

    for byte in password:
        update(byte)
    out = bytearray()
    for byte in bytes(range(1, 12)) + bytes([check]) + plain:
        temp = (keys[2] | 2) & 0xFFFF
        out.append(byte ^ (((temp * (temp ^ 1)) >> 8) & 0xFF))
        update(byte)
    return bytes(out)


def zip_of(*members: tuple[str, bytes, bytes | None]) -> bytes:
    """A stored ZIP of (name, data, password) members; a member with a password is ZipCrypto-encrypted."""
    import zlib

    local, central = b"", b""
    for name, data, password in members:
        crc = zlib.crc32(data)
        flag = 1 if password else 0
        body = _zipcrypto(data, password, crc >> 24) if password else data
        fields = struct.pack("<HHHHHIII", 20, flag, 0, 0, 0, crc, len(body), len(data))
        offset = len(local)
        local += b"PK\x03\x04" + fields + struct.pack("<HH", len(name), 0) + name.encode() + body
        central += (
            b"PK\x01\x02" + struct.pack("<H", 20) + fields
            + struct.pack("<HHHHHII", len(name), 0, 0, 0, 0, 0, offset) + name.encode()
        )
    end = struct.pack("<HHHHIIH", 0, 0, len(members), len(members), len(central), len(local), 0)
    return local + central + b"PK\x05\x06" + end


# A real password-protected archive: clamd raises Heuristics.Encrypted.Zip, which the node flags (#662).
LOCKED_ZIP = zip_of(("brief.txt", b"the client's brief, behind a password\n" * 4, b"projective"))
# The same, beside a readable member carrying EICAR: the real signature must outrank the heuristic.
LOCKED_WITH_EICAR = zip_of(("brief.txt", b"locked\n" * 8, b"projective"), ("readme.com", EICAR, None))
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
        elif data.startswith(BOMB):
            self.reply(b"stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND")
        elif data.startswith(b"PK\x03\x04") and data[6] & 1:  # a ZIP whose first member is encrypted
            self.reply(b"stream: Heuristics.Encrypted.Zip FOUND")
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


def post(body: bytes, sha: str | None = None, headers: dict[str, str] | None = None, path: str = "/scan/file"):
    sha = hashlib.sha256(body).hexdigest() if sha is None else sha
    return client.post(path, content=body, headers={"X-Content-SHA256": sha, **(headers or {})})


def post_chunked(body: bytes, size: int = 7):
    """/scan/large as the app sends it: a chunked body with no Content-Length."""
    sha = hashlib.sha256(body).hexdigest()
    chunks = (body[i : i + size] for i in range(0, len(body), size))
    return client.post("/scan/large", content=chunks, headers={"X-Content-SHA256": sha})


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


def test_the_locked_zip_fixture_is_a_real_encrypted_archive():
    import io
    import zipfile

    with zipfile.ZipFile(io.BytesIO(LOCKED_ZIP)) as archive:
        (info,) = archive.infolist()
        assert info.flag_bits & 1  # encrypted
        assert archive.read(info, pwd=b"projective") == b"the client's brief, behind a password\n" * 4


@pytest.mark.parametrize("path", ["/scan/file", "/scan/large"])
def test_a_password_protected_archive_is_clean_but_flagged(path):
    # #662: clamd read nothing inside, so the file is never a plain `clean`. Runs against real clamd too.
    body = post(LOCKED_ZIP, path=path).json()
    assert (body["verdict"], body["signature"], body["flags"]) == ("clean", None, ["encrypted"])


def test_malware_beside_a_locked_member_is_infected():
    # HeuristicScanPrecedence no: a real signature in the readable member outranks the encrypted heuristic.
    body = post(LOCKED_WITH_EICAR).json()
    assert body["verdict"] == "infected"
    assert "eicar" in body["signature"].lower()
    assert body["flags"] == []


def test_clamd_conf_alerts_on_encrypted_files_and_lets_malware_win():
    conf = (Path(__file__).resolve().parents[1] / "clamav/clamd.conf").read_text()
    assert re.search(r"^AlertEncrypted yes$", conf, re.M)
    assert re.search(r"^HeuristicScanPrecedence no$", conf, re.M)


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


@pytest.mark.parametrize("key", ["MAX_UPLOAD_BYTES", "MAX_LARGE_UPLOAD_BYTES"])
def test_node_limit_trips_before_clamds(key):
    # A real clamd resets the socket at StreamMaxLength, which can turn its 413 into a 503.
    root = Path(__file__).resolve().parent.parent
    node = int(re.search(rf'\b{key}: "(\d+)"', (root / "compose.yaml").read_text()).group(1))
    clamd_mib = int(re.search(r"^StreamMaxLength (\d+)M$", (root / "clamav/clamd.conf").read_text(), re.M).group(1))
    assert node <= clamd_mib * 1024 * 1024
    assert node == getattr(main, key)  # the code default matches what compose sets


def test_large_limit_is_clamavs_own_ceiling():
    # clamd logs "File size limit set to 2147483645 bytes" for MaxFileSize 2048M: a file past that is
    # Heuristics.Limits.Exceeded, so the node refuses it as too large instead of streaming it in vain.
    assert main.MAX_LARGE_UPLOAD_BYTES == 2147483645


def test_scan_time_fits_inside_the_node_and_gateway_timeouts():
    root = Path(__file__).resolve().parent.parent
    conf = (root / "clamav/clamd.conf").read_text()
    assert re.search(r"^AlertExceedsMax yes$", conf, re.M)  # a limit passed is never `clean`
    max_scan_s = int(re.search(r"^MaxScanTime (\d+)$", conf, re.M).group(1)) / 1000
    gateway = yaml.safe_load((root / "contract/openapi.yaml").read_text(encoding="utf-8"))["x-gateway"]
    assert max_scan_s < clamd.LARGE_SCAN_TIMEOUT_S < gateway["/scan/large"]["timeout_seconds"]
    assert clamd.SCAN_TIMEOUT_S < gateway["/scan/file"]["timeout_seconds"]


def test_scan_large_takes_a_chunked_body():
    body = post_chunked(PDF).json()
    assert (body["verdict"], body["signature"], body["flags"]) == ("clean", None, [])
    infected = post_chunked(EICAR).json()
    assert infected["verdict"] == "infected"
    assert "eicar" in infected["signature"].lower()


def test_scan_large_has_its_own_limit(monkeypatch):
    monkeypatch.setattr(main, "MAX_LARGE_UPLOAD_BYTES", len(PDF) - 1)
    assert post_chunked(PDF).status_code == 413
    assert post(PDF).status_code == 200  # /scan/file keeps MAX_UPLOAD_BYTES
    monkeypatch.setattr(main, "MAX_UPLOAD_BYTES", len(PDF) - 1)
    monkeypatch.setattr(main, "MAX_LARGE_UPLOAD_BYTES", len(PDF))
    assert post_chunked(PDF).status_code == 200  # and /scan/large does not read it


def test_scan_large_refuses_a_hash_mismatch():
    assert post(PDF, sha=hashlib.sha256(EICAR).hexdigest(), path="/scan/large").status_code == 400


@fake_only
@pytest.mark.parametrize("path", ["/scan/file", "/scan/large"])
def test_a_clamd_limit_passed_is_413_never_clean(path, caplog):
    caplog.set_level("INFO", logger="safety-api")
    response = post(BOMB, path=path)
    assert response.status_code == 413
    assert response.json() == {
        "error": "payload_too_large",
        "message": "The file is too large to scan in full.",
        "retryable": False,
    }
    assert "verdict=too_large" in caplog.text
    assert "limits" not in caplog.text.lower()  # the signature never reaches a log


def test_scan_large_runs_one_at_a_time(monkeypatch, tmp_path):
    monkeypatch.setattr(main, "LARGE_SCAN_LOCK", str(tmp_path / "scan-large.lock"))
    held = os.open(main.LARGE_SCAN_LOCK, os.O_CREAT | os.O_RDWR)
    fcntl.flock(held, fcntl.LOCK_EX)  # a large scan in flight, in another worker
    try:
        response = post_chunked(PDF)
    finally:
        fcntl.flock(held, fcntl.LOCK_UN)
        os.close(held)
    assert response.status_code == 503
    assert response.json() == {
        "error": "engine_unavailable",
        "message": "A large file is already being scanned. Try again shortly.",
        "retryable": True,
    }
    assert post(PDF).status_code == 200  # /scan/file is not held up by it
    assert post_chunked(PDF).status_code == 200  # and the next large scan runs once the first is done


def test_scan_large_uses_its_own_timeout(monkeypatch):
    with socket.create_server(("127.0.0.1", 0)) as silent:  # accepts, never answers
        monkeypatch.setattr(clamd, "HOST", "127.0.0.1")
        monkeypatch.setattr(clamd, "PORT", silent.getsockname()[1])
        monkeypatch.setattr(clamd, "LARGE_SCAN_TIMEOUT_S", 0.5)
        assert post_chunked(PDF).status_code == 503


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
