"""safety-api: the node's FastAPI service. Routes land per prompt (N2 scan, N3 screen and remux)."""

import fcntl
import hashlib
import logging
import os
import re
import shutil
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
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
# /scan/large: a file sold as a product (MARKETPLACE SC9 phase 2, ruling A7), up to ClamAV's own ceiling
# (it clamps MaxFileSize to 2147483645 bytes, 3 short of 2 GiB). Its own limit and timeout, so the
# everyday route keeps its 64 MiB and 60 s.
MAX_LARGE_UPLOAD_BYTES = int(os.environ.get("MAX_LARGE_UPLOAD_BYTES", "2147483645"))
# One large scan at a time across the workers (N10): its spool fills clamd's tmpfs. /tmp is this
# container's own tmpfs (compose), shared by its workers and no one else, and the file holds no data.
LARGE_SCAN_LOCK = os.environ.get("LARGE_SCAN_LOCK", "/tmp/scan-large.lock")  # noqa: S108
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
    return await _scan(request, MAX_UPLOAD_BYTES, clamd.SCAN_TIMEOUT_S, "scan")


@app.post("/scan/large", response_model=None)
async def scan_large(request: Request) -> dict | JSONResponse:
    """A large file, streamed (chunked is fine): the same scan as /scan/file, bounded by its own limits.

    One at a time (N10): a large file fills clamd's spool, so a second one is refused with a retryable
    503 before its body is read, and the caller tries again later.
    """
    with _large_scan_slot() as slot:
        if not slot:
            return error(503, "engine_unavailable", "A large file is already being scanned. Try again shortly.", True)
        return await _scan(request, MAX_LARGE_UPLOAD_BYTES, clamd.LARGE_SCAN_TIMEOUT_S, "scan_large")


@contextmanager
def _large_scan_slot() -> Iterator[bool]:
    """The one large-scan slot, across every uvicorn worker: an exclusive flock on a file in the
    container's /tmp (each open file holds its own lock, so it excludes a second request in the same
    worker too). Yields False, holding nothing, when another scan has it."""
    fd = os.open(LARGE_SCAN_LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


async def _scan(request: Request, limit: int, timeout: float, kind: str) -> dict | JSONResponse:
    expected = request.headers.get("x-content-sha256", "")
    if not _SHA256.fullmatch(expected):
        return error(400, "invalid_request", "X-Content-SHA256 must be the body's lowercase hex SHA-256.")
    rid, started = _request_id(request), time.perf_counter()
    digest, size = hashlib.sha256(), 0

    async def body():
        nonlocal size
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                raise clamd.StreamTooLarge
            digest.update(chunk)
            yield chunk

    try:
        signature = await clamd.scan(body(), timeout)
        engine = await clamd.version()
    except clamd.StreamTooLarge:
        return error(413, "payload_too_large", "The file exceeds the scan limit.")
    except clamd.ClamdUnavailable:
        log.warning("%s request_id=%s verdict=error ms=%d", kind, rid, _ms(started))
        return error(503, "engine_unavailable", "The malware scanner is unavailable.", retryable=True)
    if digest.hexdigest() != expected:
        return error(400, "invalid_request", "The body does not match X-Content-SHA256.")

    if signature and signature.startswith(clamd.LIMITS_EXCEEDED):
        # AlertExceedsMax: clamd stopped before the end of the file or archive, so part of it went
        # unscanned. That is never `clean`: the caller hears it is too large to check.
        log.info("%s request_id=%s verdict=too_large ms=%d", kind, rid, _ms(started))
        return error(413, "payload_too_large", "The file is too large to scan in full.")
    flags = []
    if signature and signature.startswith(clamd.MACROS):  # AV-5: admitted privately, flagged, never published
        signature, flags = None, ["macros"]
    elif signature and signature.startswith(clamd.ENCRYPTED):
        # #662: clamd could not read inside a password-protected file, so it is admitted with a flag the
        # app warns about before anyone downloads it, never as a plain `clean`. HeuristicScanPrecedence
        # no lets real malware in its readable parts outrank this and answer `infected` instead.
        signature, flags = None, ["encrypted"]
    verdict = "infected" if signature else "clean"
    ms = _ms(started)
    log.info(
        "%s request_id=%s verdict=%s ms=%d clamav=%s db=%s",
        *(kind, rid, verdict, ms, engine["clamav"], engine["db_version"]),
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


# `message`: an attachment on a first-contact message, screened before it is delivered (Projective #684).
_PURPOSES = ("avatar", "showcase", "catalogue", "public_asset", "message")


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
