"""safety-api: the node's FastAPI service. Routes land per prompt (N2 scan, N3 screen)."""

import hashlib
import logging
import os
import re
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated, BinaryIO

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import JSONResponse
from PIL import Image

from app import auth, clamd, screen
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


_PURPOSES = ("avatar", "showcase", "catalogue", "public_asset")


def _screen_upload(
    kind: str,
    request: Request,
    upload: UploadFile | None,
    purpose: str,
    frames_of: Callable[[BinaryIO], list[Image.Image]],
    budget_s: float,
    thresholds: str | None,
) -> dict | JSONResponse:
    if upload is None or purpose not in _PURPOSES:
        return error(400, "invalid_request", f"Send the `{kind}` file and a `purpose` ({', '.join(_PURPOSES)}).")
    if upload.size is not None and upload.size > MAX_UPLOAD_BYTES:
        return error(413, "payload_too_large", "The upload exceeds the screening limit.")
    try:  # Decision #345 (e): the app's moderation_image_thresholds when sent, else the node's defaults
        limits = screen.parse_thresholds(thresholds) if thresholds else screen.THRESHOLDS
    except ValueError:
        message = "`moderation_image_thresholds` must map known NudeNet labels or OCR entity types to 0–1."
        return error(400, "invalid_request", message)
    rid, started = _request_id(request), time.perf_counter()
    try:
        result = screen.screen(frames_of(upload.file), deadline=started + budget_s, limits=limits)
        result |= {"version": screen.versions(), "ms": _ms(started)}
    except screen.Refused as refused:
        log.warning("screen_%s request_id=%s verdict=refused status=%d ms=%d", kind, rid, refused.args[0], _ms(started))
        return error(*refused.args)
    log.info(
        "screen_%s request_id=%s verdict=%s frames=%d ms=%d nudenet=%s",
        *(kind, rid, result["verdict"], result["scores"]["frames"], result["ms"], result["version"]["nudenet"]),
    )
    return result


# Sync routes: NudeNet, Tesseract and ffmpeg are CPU-bound, so FastAPI runs them in its threadpool.
# Each budget sits inside the gateway's response timeout (15 s and 110 s).
@app.post("/screen/image", response_model=None)
def screen_image(
    request: Request,
    image: Annotated[UploadFile | None, File()] = None,
    purpose: Annotated[str, Form()] = "",
    moderation_image_thresholds: Annotated[str | None, Form()] = None,
) -> dict | JSONResponse:
    return _screen_upload(
        "image", request, image, purpose, lambda f: [screen.decode_image(f.read())], 12, moderation_image_thresholds
    )


@app.post("/screen/video", response_model=None)
def screen_video(
    request: Request,
    video: Annotated[UploadFile | None, File()] = None,
    purpose: Annotated[str, Form()] = "",
    moderation_image_thresholds: Annotated[str | None, Form()] = None,
) -> dict | JSONResponse:
    return _screen_upload("video", request, video, purpose, screen.sample_frames, 100, moderation_image_thresholds)
