"""safety-api: the node's FastAPI service. Routes land per prompt (N2 scan, N3 screen)."""

import hashlib
import logging
import os
import re
import time
import uuid
from datetime import UTC, datetime

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app import auth, clamd
from app.errors import error

app = FastAPI(title="projective-safety", docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(auth.router)

# Log lines carry request id, verdict, latency and engine version only: never content, names or signatures.
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("safety-api")

MAX_UPLOAD_BYTES = int(os.environ.get("MAX_UPLOAD_BYTES", "67108864"))
_SHA256 = re.compile(r"[a-f0-9]{64}")
_REQUEST_ID = re.compile(r"[A-Za-z0-9-]{1,64}")


def _request_id(request: Request) -> str:
    rid = request.headers.get("x-request-id", "")
    return rid if _REQUEST_ID.fullmatch(rid) else uuid.uuid4().hex  # never log caller-shaped text


def _ms(started: float) -> int:
    return round((time.perf_counter() - started) * 1000)


@app.get("/healthz", response_model=None)
async def healthz(request: Request) -> dict | JSONResponse:
    try:
        engine = await clamd.version()
    except clamd.ClamdUnavailable:
        return JSONResponse(status_code=503, content={"ok": False})
    if not auth.authorized(request.headers.get("authorization", "")):
        return {"ok": True}
    age = datetime.now(UTC) - datetime.fromisoformat(engine["db_time"])
    return {"ok": True, "details": {"clamd": {**engine, "db_age_s": int(age.total_seconds())}}}


@app.post("/scan/file", response_model=None)
async def scan_file(request: Request) -> dict | JSONResponse:
    expected = request.headers.get("x-content-sha256", "")
    if not _SHA256.fullmatch(expected):
        return error(400, "invalid_request", "X-Content-SHA256 must be the body's lowercase hex SHA-256.")
    rid, started = _request_id(request), time.perf_counter()
    digest, size = hashlib.sha256(), 0

    async def body():
        nonlocal size
        async for chunk in request.stream():
            size += len(chunk)
            if size > MAX_UPLOAD_BYTES:
                raise clamd.StreamTooLarge
            digest.update(chunk)
            yield chunk

    try:
        signature = await clamd.scan(body())
        engine = await clamd.version()
    except clamd.StreamTooLarge:
        return error(413, "payload_too_large", "The file exceeds the scan limit.")
    except clamd.ClamdUnavailable:
        log.warning("scan request_id=%s verdict=error ms=%d", rid, _ms(started))
        return error(503, "engine_unavailable", "The malware scanner is unavailable.", retryable=True)
    if digest.hexdigest() != expected:
        return error(400, "invalid_request", "The body does not match X-Content-SHA256.")

    flags = []
    if signature and signature.startswith(clamd.MACROS):  # AV-5: admitted privately, flagged, never published
        signature, flags = None, ["macros"]
    verdict = "infected" if signature else "clean"
    ms = _ms(started)
    log.info(
        "scan request_id=%s verdict=%s ms=%d clamav=%s db=%s",
        *(rid, verdict, ms, engine["clamav"], engine["db_version"]),
    )
    return {
        "verdict": verdict,
        "signature": signature,
        "flags": flags,
        "scores": {},
        "model": "clamav",
        "version": engine,
        "ms": ms,
    }
