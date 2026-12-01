"""safety-api: the node's FastAPI service. Routes land per prompt (N2 scan, N3 screen and remux)."""

import hashlib
import logging
import os
import re
import shutil
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, BinaryIO

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from PIL import Image
from starlette.types import Receive, Scope, Send

from app import auth, clamd, remux, screen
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
    recognizers: str | None,
    return_frames: str | None = None,
) -> dict | JSONResponse:
    if upload is None or purpose not in _PURPOSES:
        return error(400, "invalid_request", f"Send the `{kind}` file and a `purpose` ({', '.join(_PURPOSES)}).")
    if return_frames not in (None, screen.RETURN_FRAMES):
        return error(400, "invalid_request", f"`return_frames` takes `{screen.RETURN_FRAMES}` only.")
    if upload.size is not None and upload.size > MAX_UPLOAD_BYTES:
        return error(413, "payload_too_large", "The upload exceeds the screening limit.")
    try:
        limits, adhoc = screen.request_policy(thresholds, recognizers)
    except ValueError as invalid:
        return error(400, "invalid_request", str(invalid))
    rid, started = _request_id(request), time.perf_counter()
    try:
        frames = frames_of(upload.file)
        result = screen.screen(frames, started + budget_s, limits, adhoc)
        if return_frames:
            result["frames"] = screen.encode_frames(frames)
        del frames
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
    ad_hoc_recognizers: Annotated[str | None, Form()] = None,
) -> dict | JSONResponse:
    return _screen_upload(
        "image", request, image, purpose, screen.still_frames, 12, moderation_image_thresholds, ad_hoc_recognizers
    )


@app.post("/screen/video", response_model=None)
def screen_video(
    request: Request,
    video: Annotated[UploadFile | None, File()] = None,
    purpose: Annotated[str, Form()] = "",
    moderation_image_thresholds: Annotated[str | None, Form()] = None,
    ad_hoc_recognizers: Annotated[str | None, Form()] = None,
    return_frames: Annotated[str | None, Form()] = None,
) -> dict | JSONResponse:
    return _screen_upload(
        "video",
        request,
        video,
        purpose,
        screen.sample_frames,
        100,
        moderation_image_thresholds,
        ad_hoc_recognizers,
        return_frames,
    )


class _RemuxedFile(FileResponse):
    """The remuxed file, whose temporary directory goes once the body is sent, or once sending fails.

    Starlette runs a response's background task only after a clean send, so the removal sits in a `finally`:
    a client that drops mid-body must not leave 64 MiB on tmpfs.
    """

    def __init__(self, path: Path, workdir: Path, **kwargs) -> None:
        super().__init__(path, **kwargs)
        self.workdir = workdir

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            shutil.rmtree(self.workdir, ignore_errors=True)  # two files on tmpfs: no thread needed


# The remux answers with the file itself (contract `/remux/video`), not the verdict envelope. Its budget sits
# inside the gateway's 110 s; the temporary directory is removed once the response has been sent.
@app.post("/remux/video", response_model=None)
def remux_video(
    request: Request,
    video: Annotated[UploadFile | None, File()] = None,
    purpose: Annotated[str, Form()] = "",
) -> _RemuxedFile | JSONResponse:
    if video is None or purpose not in _PURPOSES:
        return error(400, "invalid_request", f"Send the `video` file and a `purpose` ({', '.join(_PURPOSES)}).")
    if video.size is not None and video.size > MAX_UPLOAD_BYTES:
        return error(413, "payload_too_large", "The upload exceeds the remux limit.")
    rid, started = _request_id(request), time.perf_counter()
    try:
        out = remux.remux(video.file, started + 100)
    except screen.Refused as refused:
        log.warning("remux request_id=%s outcome=refused status=%d ms=%d", rid, refused.args[0], _ms(started))
        return error(*refused.args)
    ms = _ms(started)
    log.info("remux request_id=%s outcome=ok ms=%d ffmpeg=%s", rid, ms, out.version)
    return _RemuxedFile(
        out.path,
        out.workdir,
        media_type=out.content_type,
        headers={
            "X-Content-SHA256": out.sha256,
            "X-Request-Id": rid,
            "X-Remux-Version": out.version,
            "X-Remux-Ms": str(ms),
        },
    )
